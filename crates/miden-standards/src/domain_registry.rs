use miden_crypto::hash::eidos::domain::{DomainVersion, FeltSequence, namespace};

// STANDARDS DOMAIN REGISTRY
// ================================================================================================

miden_crypto::eidos_domain_registry! {
    /// Eidos domains maintained by the standards library.
    ///
    /// Within the `MIDEN_PROTOCOL` namespace, local IDs `0x8000..0x10000` are reserved for
    /// Standards, Agglayer, and USDCx domains. See
    /// [`ProtocolDomainRegistry`](miden_protocol::ProtocolDomainRegistry) for the protocol's share.
    ///
    /// The MASM selectors must match these domain tags.
    pub registry StandardsDomainRegistry {
        namespace: namespace::MIDEN_PROTOCOL;
        domains: {
            pub MULTISIG_SMART_CANCEL_PROPOSAL_DOMAIN: MultisigSmartCancelProposalDomain {
                local_id: 0x8000,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "Smart multisig proposal cancellation signing messages.",
                schema: "param0 = 8 Felts; param1 = param2 = 0; \
                    transaction summary commitment followed by an empty word",
            }
            pub MINT_ON_PAYMENT_SENDER_COMMITMENT_DOMAIN: MintOnPaymentSenderCommitmentDomain {
                local_id: 0x8001,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "MINT_ON_PAYMENT note sender commitments.",
                schema: "param0 = 8 Felts; param1 = param2 = 0; \
                    note serial number followed by [sender_id_suffix, sender_id_prefix, 0, 0]",
            }
            pub MINT_ON_PAYMENT_ASSET_VALUE_DOMAIN: MintOnPaymentAssetValueDomain {
                local_id: 0x8002,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "Values of the assets minted by MINT_ON_PAYMENT notes.",
                schema: "param0 = 12 Felts; param1 = param2 = 0; \
                    terms commitment, payment assets commitment, sender commitment; \
                    zero-pad the final block",
            }
            pub TOKEN_RESTRICTION_REPLACEMENT_TOKEN_DOMAIN: TokenRestrictionReplacementTokenDomain {
                local_id: 0x8003,
                version: DomainVersion::numbered(1),
                encoding: FeltSequence,
                description: "Values of the replacement tokens of confiscated non-fungible tokens.",
                schema: "param0 = 8 Felts; param1 = param2 = 0; \
                    [token_id_suffix, token_id_prefix, 0, 0] of the confiscated token followed \
                    by the salt chosen by the faucet's authority",
            }
        }
    }
}
