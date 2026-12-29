//! Protocol Eidos domain assignments.
//!
//! A domain tag packs an 8-bit namespace, a 16-bit local ID, and an 8-bit version. The domain ID
//! consists of the namespace and local ID, so it is the full tag shifted right by eight bits.
//! For example, the account-patch tag is `0x02000000` and its domain ID is `0x020000`.
//!
//! The initializer receives the full domain tag encoded as a Felt. A zero version byte delegates
//! versioning to the payload schema. Patch and delta payloads carry their layout version in the
//! first element of a nonempty preimage. Numbered domain tags carry their construction version in
//! the tag itself.

use miden_crypto::hash::eidos::domain::{
    DELEGATED_VERSIONING,
    DomainVersion,
    FeltSequence,
    namespace,
};

// EIDOS DOMAINS
// ================================================================================================

miden_crypto::eidos_domain_registry! {
    /// Eidos domains maintained by the Miden protocol.
    ///
    /// Within the `MIDEN_PROTOCOL` namespace, local IDs `0x0000..0x8000` are reserved for
    /// protocol domains and `0x8000..0x10000` for Standards, Agglayer, and USDCx domains.
    ///
    /// Patch and delta commitments delegate versioning to their payload schemas. Non-empty
    /// payloads start with the layout version as one Felt; empty objects use an empty payload.
    /// The slot name advice key uses a numbered hash construction over a slot ID.
    ///
    /// The domain tags used in MASM must match these assignments.
    pub registry ProtocolDomainRegistry {
        namespace: namespace::MIDEN_PROTOCOL;
        domains: {
            pub ACCOUNT_PATCH_COMMITMENT_DOMAIN: AccountPatchCommitmentDomain {
                local_id: 0,
                version: DELEGATED_VERSIONING,
                encoding: FeltSequence,
                description: "Account patch commitments.",
                schema: "param0 = Felt count; param1 = param2 = 0; \
                    first Felt = layout version for non-empty patches; \
                    empty patches = empty sequence; zero-pad partial or empty block",
            }
            pub ACCOUNT_DELTA_COMMITMENT_DOMAIN: AccountDeltaCommitmentDomain {
                local_id: 1,
                version: DELEGATED_VERSIONING,
                encoding: FeltSequence,
                description: "Account delta commitments.",
                schema: "param0 = Felt count; param1 = param2 = 0; \
                    first Felt = layout version for non-empty deltas; \
                    empty deltas = empty sequence; zero-pad partial or empty block",
            }
            pub TRANSACTION_LOGS_COMMITMENT_DOMAIN: TransactionLogsCommitmentDomain {
                local_id: 3,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "Ordered transaction log commitments.",
                schema: "param0 = Felt count; param1 = param2 = 0; \
                    log commitments in emission order; zero-pad the final block",
            }
            pub TRANSACTION_LOG_COMMITMENT_DOMAIN: TransactionLogCommitmentDomain {
                local_id: 4,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "Individual transaction log commitments.",
                schema: "param0 = 8 Felts; param1 = param2 = 0; \
                    emitter suffix, emitter prefix, topic suffix, topic prefix, content commitment",
            }
            pub TRANSACTION_CODE_PATCH_COMMITMENT_DOMAIN: TransactionCodePatchCommitmentDomain {
                local_id: 5,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "Transaction code patch commitments.",
                schema: "param0 = 8 Felts; param1 = param2 = 0; \
                    created procedures commitment, dependencies commitment",
            }
            pub IES_SEAL_EPHEMERAL_SECRET_DOMAIN: IesSealEphemeralSecretDomain {
                local_id: 6,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "IES seal ephemeral secret derivation.",
                schema: "param0 = 22 Felts; param1 = param2 = 0; \
                    seed as eight u32 limbs of four little-endian bytes each, request index, \
                    recipient public key (5), context digest, plaintext digest; \
                    zero-pad the final block",
            }
            pub BATCH_CODE_PATCH_COMMITMENT_DOMAIN: BatchCodePatchCommitmentDomain {
                local_id: 7,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "Batch code patch commitments.",
                schema: "param0 = 8 Felts; param1 = param2 = 0; \
                    created procedures commitment, dependencies commitment",
            }
            pub BLOCK_CODE_PATCH_COMMITMENT_DOMAIN: BlockCodePatchCommitmentDomain {
                local_id: 8,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "Block code patch commitments.",
                schema: "param0 = 8 Felts; param1 = param2 = 0; \
                    created procedures commitment, dependencies commitment",
            }
            pub ACCOUNT_CODE_UPGRADE_COMMITMENT_DOMAIN: AccountCodeUpgradeCommitmentDomain {
                local_id: 9,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "Account code upgrade commitments.",
                schema: "param0 = 12 Felts; param1 = param2 = 0; \
                    removed procedures commitment, added procedures commitment, \
                    new auth procedure root or empty word; zero-pad the final block",
            }
            pub ACCOUNT_STORAGE_UPGRADE_COMMITMENT_DOMAIN: AccountStorageUpgradeCommitmentDomain {
                local_id: 10,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "Account storage upgrade commitments.",
                schema: "param0 = 8 Felts; param1 = param2 = 0; \
                    created slots commitment, removed slots commitment",
            }
            pub ACCOUNT_STORAGE_SLOT_NAME_ADVICE_DOMAIN: AccountStorageSlotNameAdviceDomain {
                local_id: 11,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "Advice-map keys of the slot names of an account storage upgrade.",
                schema: "param0 = 2 Felts; param1 = 0; param2 = 0; \
                    slot ID suffix, slot ID prefix; zero-pad the final block",
            }
        }
    }
}
