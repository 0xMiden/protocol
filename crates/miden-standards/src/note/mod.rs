use alloc::boxed::Box;
use alloc::string::ToString;
use core::error::Error;

use miden_protocol::Felt;
use miden_protocol::account::AccountId;
use miden_protocol::block::BlockNumber;
use miden_protocol::note::{Note, NoteScript, NoteScriptRoot};

use self::config::{
    AllowlistConfigNote,
    AuthorityConfigNote,
    BlocklistConfigNote,
    ConstantFeePolicyConfigNote,
    EncryptedAssetsIssuerKeyConfigNote,
    FaucetMetadataConfigNote,
    FaucetPolicyConfigNote,
    MinBurnAmountConfigNote,
    NetworkAccountConfigNote,
    OwnerConfigNote,
    PauseConfigNote,
    RbacConfigNote,
    SupplyRestrictionConfigNote,
};

pub mod config;
pub mod costs;

mod burn;
pub use burn::BurnNote;

mod escrow;
pub use escrow::{EscrowNote, EscrowNoteStorage};

mod fee_sponsorship;
pub use fee_sponsorship::{FeeSponsorshipNote, FeeSponsorshipNoteStorage, ReclaimError};

mod execution_hint;
pub use execution_hint::NoteExecutionHint;

mod mint;
pub use mint::{MintNote, MintNoteStorage};

mod mint_on_payment;
pub use mint_on_payment::{MintOnPaymentNote, MintOnPaymentNoteStorage};

mod p2id;
pub use p2id::{P2idNote, P2idNoteStorage};

mod p2ide;
pub use p2ide::{P2ideNote, P2ideNoteStorage};

mod pswap;
pub use pswap::{PswapNote, PswapNoteAttachment, PswapNoteStorage};

mod swap;
pub use swap::{SwapNote, SwapNoteStorage, SwapPayback, payback_serial_from_swap};

mod tx_fee;
pub use tx_fee::TxFeeNote;

mod upgrade;
pub use upgrade::UpgradeNote;

mod network_account_target;
pub use network_account_target::{NetworkAccountTarget, NetworkAccountTargetError};

mod account_code_upgrade_attachment;
pub use account_code_upgrade_attachment::{
    AccountCodeUpgradeAttachment,
    AccountCodeUpgradeAttachmentError,
};

mod encrypted_assets_attachment;
pub use encrypted_assets_attachment::{
    EncryptedAssetsAttachment,
    EncryptedAssetsAttachmentError,
    EncryptedAssetsIssuerKey,
};

mod network_note;
pub use network_note::{AccountTargetNetworkNote, NetworkNoteExt};

mod standard_note_attachment;
use miden_protocol::errors::NoteError;
pub use standard_note_attachment::StandardNoteAttachment;
// STANDARD NOTE
// ================================================================================================

/// The enum holding the types of standard notes provided by `miden-standards`.
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandardNote {
    P2ID,
    P2IDE,
    SWAP,
    PSWAP,
    ESCROW,
    MINT,
    MINT_ON_PAYMENT,
    BURN,
    CONSTANT_FEE_POLICY_CONFIG,
    FAUCET_POLICY_CONFIG,
    FAUCET_METADATA_CONFIG,
    MIN_BURN_AMOUNT_CONFIG,
    ENCRYPTED_ASSETS_ISSUER_KEY_CONFIG,
    ALLOWLIST_CONFIG,
    BLOCKLIST_CONFIG,
    PAUSE_CONFIG,
    OWNER_CONFIG,
    RBAC_CONFIG,
    SUPPLY_RESTRICTION_CONFIG,
    AUTHORITY_CONFIG,
    NETWORK_ACCOUNT_CONFIG,
    UPGRADE,
    FEE_SPONSORSHIP,
    TX_FEE,
}

impl StandardNote {
    // CONSTRUCTOR
    // --------------------------------------------------------------------------------------------

    /// Returns a [`StandardNote`] instance based on the provided [`NoteScript`]. Returns `None`
    /// if the provided script does not match any standard note script.
    pub fn from_script(script: &NoteScript) -> Option<Self> {
        Self::from_script_root(script.root())
    }

    /// Returns a [`StandardNote`] instance based on the provided script root. Returns `None` if
    /// the provided root does not match any standard note script.
    pub fn from_script_root(root: NoteScriptRoot) -> Option<Self> {
        if root == P2idNote::script_root() {
            return Some(Self::P2ID);
        }
        if root == P2ideNote::script_root() {
            return Some(Self::P2IDE);
        }
        if root == SwapNote::script_root() {
            return Some(Self::SWAP);
        }
        if root == PswapNote::script_root() {
            return Some(Self::PSWAP);
        }
        if root == EscrowNote::script_root() {
            return Some(Self::ESCROW);
        }
        if root == MintNote::script_root() {
            return Some(Self::MINT);
        }
        if root == MintOnPaymentNote::script_root() {
            return Some(Self::MINT_ON_PAYMENT);
        }
        if root == BurnNote::script_root() {
            return Some(Self::BURN);
        }
        if root == ConstantFeePolicyConfigNote::script_root() {
            return Some(Self::CONSTANT_FEE_POLICY_CONFIG);
        }
        if root == FaucetPolicyConfigNote::script_root() {
            return Some(Self::FAUCET_POLICY_CONFIG);
        }
        if root == FaucetMetadataConfigNote::script_root() {
            return Some(Self::FAUCET_METADATA_CONFIG);
        }
        if root == MinBurnAmountConfigNote::script_root() {
            return Some(Self::MIN_BURN_AMOUNT_CONFIG);
        }
        if root == EncryptedAssetsIssuerKeyConfigNote::script_root() {
            return Some(Self::ENCRYPTED_ASSETS_ISSUER_KEY_CONFIG);
        }
        if root == AllowlistConfigNote::script_root() {
            return Some(Self::ALLOWLIST_CONFIG);
        }
        if root == BlocklistConfigNote::script_root() {
            return Some(Self::BLOCKLIST_CONFIG);
        }
        if root == PauseConfigNote::script_root() {
            return Some(Self::PAUSE_CONFIG);
        }
        if root == OwnerConfigNote::script_root() {
            return Some(Self::OWNER_CONFIG);
        }
        if root == RbacConfigNote::script_root() {
            return Some(Self::RBAC_CONFIG);
        }
        if root == SupplyRestrictionConfigNote::script_root() {
            return Some(Self::SUPPLY_RESTRICTION_CONFIG);
        }
        if root == AuthorityConfigNote::script_root() {
            return Some(Self::AUTHORITY_CONFIG);
        }
        if root == NetworkAccountConfigNote::script_root() {
            return Some(Self::NETWORK_ACCOUNT_CONFIG);
        }
        if root == UpgradeNote::script_root() {
            return Some(Self::UPGRADE);
        }
        if root == FeeSponsorshipNote::script_root() {
            return Some(Self::FEE_SPONSORSHIP);
        }
        if root == TxFeeNote::script_root() {
            return Some(Self::TX_FEE);
        }

        None
    }

    // PUBLIC ACCESSORS
    // --------------------------------------------------------------------------------------------

    /// Returns the name of this [`StandardNote`] variant as a string.
    pub fn name(&self) -> &'static str {
        match self {
            Self::P2ID => "P2ID",
            Self::P2IDE => "P2IDE",
            Self::SWAP => "SWAP",
            Self::PSWAP => "PSWAP",
            Self::ESCROW => "ESCROW",
            Self::MINT => "MINT",
            Self::MINT_ON_PAYMENT => "MINT_ON_PAYMENT",
            Self::BURN => "BURN",
            Self::CONSTANT_FEE_POLICY_CONFIG => "CONSTANT_FEE_POLICY_CONFIG",
            Self::FAUCET_POLICY_CONFIG => "FAUCET_POLICY_CONFIG",
            Self::FAUCET_METADATA_CONFIG => "FAUCET_METADATA_CONFIG",
            Self::MIN_BURN_AMOUNT_CONFIG => "MIN_BURN_AMOUNT_CONFIG",
            Self::ENCRYPTED_ASSETS_ISSUER_KEY_CONFIG => "ENCRYPTED_ASSETS_ISSUER_KEY_CONFIG",
            Self::ALLOWLIST_CONFIG => "ALLOWLIST_CONFIG",
            Self::BLOCKLIST_CONFIG => "BLOCKLIST_CONFIG",
            Self::PAUSE_CONFIG => "PAUSE_CONFIG",
            Self::OWNER_CONFIG => "OWNER_CONFIG",
            Self::RBAC_CONFIG => "RBAC_CONFIG",
            Self::SUPPLY_RESTRICTION_CONFIG => "SUPPLY_RESTRICTION_CONFIG",
            Self::AUTHORITY_CONFIG => "AUTHORITY_CONFIG",
            Self::NETWORK_ACCOUNT_CONFIG => "NETWORK_ACCOUNT_CONFIG",
            Self::UPGRADE => "UPGRADE",
            Self::FEE_SPONSORSHIP => "FEE_SPONSORSHIP",
            Self::TX_FEE => "TX_FEE",
        }
    }

    /// Returns the [`NumStorageItems`] items this kind of note accepts.
    pub fn num_storage_items(&self) -> NumStorageItems {
        match self {
            Self::P2ID => NumStorageItems::Exact(P2idNote::NUM_STORAGE_ITEMS),
            Self::P2IDE => NumStorageItems::Exact(P2ideNote::NUM_STORAGE_ITEMS),
            Self::SWAP => SwapNote::NUM_STORAGE_ITEMS,
            Self::PSWAP => NumStorageItems::Exact(PswapNote::NUM_STORAGE_ITEMS),
            Self::ESCROW => NumStorageItems::Exact(EscrowNote::NUM_STORAGE_ITEMS),
            Self::MINT => MintNote::NUM_STORAGE_ITEMS,
            Self::MINT_ON_PAYMENT => NumStorageItems::Exact(MintOnPaymentNote::NUM_STORAGE_ITEMS),
            Self::BURN => NumStorageItems::Exact(BurnNote::NUM_STORAGE_ITEMS),
            Self::CONSTANT_FEE_POLICY_CONFIG => {
                NumStorageItems::Exact(ConstantFeePolicyConfigNote::NUM_STORAGE_ITEMS)
            },
            Self::FAUCET_POLICY_CONFIG => {
                NumStorageItems::Exact(FaucetPolicyConfigNote::NUM_STORAGE_ITEMS)
            },
            Self::FAUCET_METADATA_CONFIG => FaucetMetadataConfigNote::NUM_STORAGE_ITEMS,
            Self::MIN_BURN_AMOUNT_CONFIG => {
                NumStorageItems::Exact(MinBurnAmountConfigNote::NUM_STORAGE_ITEMS)
            },
            Self::ENCRYPTED_ASSETS_ISSUER_KEY_CONFIG => {
                NumStorageItems::Exact(EncryptedAssetsIssuerKeyConfigNote::NUM_STORAGE_ITEMS)
            },
            Self::ALLOWLIST_CONFIG => {
                NumStorageItems::Exact(AllowlistConfigNote::NUM_STORAGE_ITEMS)
            },
            Self::BLOCKLIST_CONFIG => {
                NumStorageItems::Exact(BlocklistConfigNote::NUM_STORAGE_ITEMS)
            },
            Self::PAUSE_CONFIG => NumStorageItems::Exact(PauseConfigNote::NUM_STORAGE_ITEMS),
            Self::OWNER_CONFIG => OwnerConfigNote::NUM_STORAGE_ITEMS,
            Self::RBAC_CONFIG => RbacConfigNote::NUM_STORAGE_ITEMS,
            Self::SUPPLY_RESTRICTION_CONFIG => {
                NumStorageItems::Exact(SupplyRestrictionConfigNote::NUM_STORAGE_ITEMS)
            },
            Self::AUTHORITY_CONFIG => AuthorityConfigNote::NUM_STORAGE_ITEMS,
            Self::NETWORK_ACCOUNT_CONFIG => {
                NumStorageItems::Exact(NetworkAccountConfigNote::NUM_STORAGE_ITEMS)
            },
            Self::UPGRADE => NumStorageItems::Exact(UpgradeNote::NUM_STORAGE_ITEMS),
            Self::FEE_SPONSORSHIP => NumStorageItems::Exact(FeeSponsorshipNote::NUM_STORAGE_ITEMS),
            Self::TX_FEE => NumStorageItems::Exact(TxFeeNote::NUM_STORAGE_ITEMS),
        }
    }

    /// Returns the note script of the current [StandardNote] instance.
    pub fn script(&self) -> NoteScript {
        match self {
            Self::P2ID => P2idNote::script(),
            Self::P2IDE => P2ideNote::script(),
            Self::SWAP => SwapNote::script(),
            Self::PSWAP => PswapNote::script(),
            Self::ESCROW => EscrowNote::script(),
            Self::MINT => MintNote::script(),
            Self::MINT_ON_PAYMENT => MintOnPaymentNote::script(),
            Self::BURN => BurnNote::script(),
            Self::CONSTANT_FEE_POLICY_CONFIG => ConstantFeePolicyConfigNote::script(),
            Self::FAUCET_POLICY_CONFIG => FaucetPolicyConfigNote::script(),
            Self::FAUCET_METADATA_CONFIG => FaucetMetadataConfigNote::script(),
            Self::MIN_BURN_AMOUNT_CONFIG => MinBurnAmountConfigNote::script(),
            Self::ENCRYPTED_ASSETS_ISSUER_KEY_CONFIG => {
                EncryptedAssetsIssuerKeyConfigNote::script()
            },
            Self::ALLOWLIST_CONFIG => AllowlistConfigNote::script(),
            Self::BLOCKLIST_CONFIG => BlocklistConfigNote::script(),
            Self::PAUSE_CONFIG => PauseConfigNote::script(),
            Self::OWNER_CONFIG => OwnerConfigNote::script(),
            Self::RBAC_CONFIG => RbacConfigNote::script(),
            Self::SUPPLY_RESTRICTION_CONFIG => SupplyRestrictionConfigNote::script(),
            Self::AUTHORITY_CONFIG => AuthorityConfigNote::script(),
            Self::NETWORK_ACCOUNT_CONFIG => NetworkAccountConfigNote::script(),
            Self::UPGRADE => UpgradeNote::script(),
            Self::FEE_SPONSORSHIP => FeeSponsorshipNote::script(),
            Self::TX_FEE => TxFeeNote::script(),
        }
    }

    /// Returns the script root of the current [StandardNote] instance.
    pub fn script_root(&self) -> NoteScriptRoot {
        match self {
            Self::P2ID => P2idNote::script_root(),
            Self::P2IDE => P2ideNote::script_root(),
            Self::SWAP => SwapNote::script_root(),
            Self::PSWAP => PswapNote::script_root(),
            Self::ESCROW => EscrowNote::script_root(),
            Self::MINT => MintNote::script_root(),
            Self::MINT_ON_PAYMENT => MintOnPaymentNote::script_root(),
            Self::BURN => BurnNote::script_root(),
            Self::CONSTANT_FEE_POLICY_CONFIG => ConstantFeePolicyConfigNote::script_root(),
            Self::FAUCET_POLICY_CONFIG => FaucetPolicyConfigNote::script_root(),
            Self::FAUCET_METADATA_CONFIG => FaucetMetadataConfigNote::script_root(),
            Self::MIN_BURN_AMOUNT_CONFIG => MinBurnAmountConfigNote::script_root(),
            Self::ENCRYPTED_ASSETS_ISSUER_KEY_CONFIG => {
                EncryptedAssetsIssuerKeyConfigNote::script_root()
            },
            Self::ALLOWLIST_CONFIG => AllowlistConfigNote::script_root(),
            Self::BLOCKLIST_CONFIG => BlocklistConfigNote::script_root(),
            Self::PAUSE_CONFIG => PauseConfigNote::script_root(),
            Self::OWNER_CONFIG => OwnerConfigNote::script_root(),
            Self::RBAC_CONFIG => RbacConfigNote::script_root(),
            Self::SUPPLY_RESTRICTION_CONFIG => SupplyRestrictionConfigNote::script_root(),
            Self::AUTHORITY_CONFIG => AuthorityConfigNote::script_root(),
            Self::NETWORK_ACCOUNT_CONFIG => NetworkAccountConfigNote::script_root(),
            Self::UPGRADE => UpgradeNote::script_root(),
            Self::FEE_SPONSORSHIP => FeeSponsorshipNote::script_root(),
            Self::TX_FEE => TxFeeNote::script_root(),
        }
    }

    /// Performs the inputs check of the provided standard note against the target account and the
    /// block number.
    ///
    /// This function returns:
    /// - `Some` if we can definitively determine whether the note can be consumed not by the target
    ///   account.
    /// - `None` if the consumption status of the note cannot be determined conclusively and further
    ///   checks are necessary.
    pub fn is_consumable(
        &self,
        note: &Note,
        target_account_id: AccountId,
        block_ref: BlockNumber,
    ) -> Option<NoteConsumptionStatus> {
        match self.is_consumable_inner(note, target_account_id, block_ref) {
            Ok(status) => status,
            Err(err) => {
                let err: Box<dyn Error + Send + Sync + 'static> = Box::from(err);
                Some(NoteConsumptionStatus::NeverConsumable(err))
            },
        }
    }

    /// Performs the inputs check of the provided note against the target account and the block
    /// number.
    ///
    /// It performs:
    /// - for `P2ID` note:
    ///     - check that note storage has correct number of values.
    ///     - assertion that the account ID provided by the note storage is equal to the target
    ///       account ID.
    /// - for `P2IDE` note:
    ///     - check that note storage has correct number of values.
    ///     - check that the target account is either the receiver account or the reclaimer account.
    ///     - check that depending on whether the target account is reclaimer or receiver, it could
    ///       be either consumed, or consumed after timelock height, or consumed after reclaim
    ///       height. Without a reclaim height, the reclaimer can never consume the note.
    /// - for `TX_FEE` note:
    ///     - check that note storage is empty; the note is otherwise consumable by any account.
    /// - for `FEE_SPONSORSHIP` note:
    ///     - check that the note parses as a [`FeeSponsorshipNote`].
    ///     - check that the target account can reclaim the note, since a note checked on its own is
    ///       one whose feature note is absent: see [`FeeSponsorshipNote::check_reclaim`]. A note
    ///       whose reclaim height is not reached yet is consumable after that height.
    fn is_consumable_inner(
        &self,
        note: &Note,
        target_account_id: AccountId,
        block_ref: BlockNumber,
    ) -> Result<Option<NoteConsumptionStatus>, NoteError> {
        match self {
            StandardNote::P2ID => {
                let input_account_id = P2idNoteStorage::try_from(note.storage().items())
                    .map_err(|e| NoteError::other_with_source("invalid P2ID note storage", e))?;

                if input_account_id.target() == target_account_id {
                    Ok(Some(NoteConsumptionStatus::ConsumableWithAuthorization))
                } else {
                    Ok(Some(NoteConsumptionStatus::NeverConsumable("account ID provided to the P2ID note storage doesn't match the target account ID".into())))
                }
            },
            StandardNote::P2IDE => {
                let storage = P2ideNoteStorage::try_from(note.storage().items())
                    .map_err(|e| NoteError::other_with_source("invalid P2IDE note storage", e))?;

                let timelock_height = storage.timelock_height().unwrap_or_default();

                // The order of the checks is the order in the note script: the target can always
                // consume the note after the timelock, also if it is the reclaimer too.
                let consumable_after = if target_account_id == storage.target() {
                    timelock_height
                } else if target_account_id == storage.reclaimer() {
                    match storage.reclaim_height() {
                        Some(reclaim_height) => reclaim_height.max(timelock_height),
                        None => {
                            return Ok(Some(NoteConsumptionStatus::NeverConsumable(
                                "note reclaim is disabled".into(),
                            )));
                        },
                    }
                } else {
                    return Ok(Some(NoteConsumptionStatus::NeverConsumable(
                        "target account of the transaction does not match neither the receiver account specified by the P2IDE storage, nor the reclaimer account".into(),
                    )));
                };

                if block_ref >= consumable_after {
                    Ok(Some(NoteConsumptionStatus::ConsumableWithAuthorization))
                } else {
                    Ok(Some(NoteConsumptionStatus::ConsumableAfter(consumable_after)))
                }
            },

            // TX_FEE notes carry no target restriction: any account can consume them, as long as
            // the note carries no storage items (the note script rejects any other
            // storage shape).
            StandardNote::TX_FEE => {
                if usize::from(note.storage().num_items()) != TxFeeNote::NUM_STORAGE_ITEMS {
                    Ok(Some(NoteConsumptionStatus::NeverConsumable(
                        "TX_FEE note carries unexpected storage items".into(),
                    )))
                } else {
                    Ok(Some(NoteConsumptionStatus::ConsumableWithAuthorization))
                }
            },

            // A FEE_SPONSORSHIP note checked on its own is one whose feature note is absent, which
            // leaves the reclaim as the only way to consume it.
            StandardNote::FEE_SPONSORSHIP => {
                let sponsorship = FeeSponsorshipNote::try_from(note)?;

                match sponsorship.check_reclaim(target_account_id, block_ref) {
                    Ok(()) => Ok(Some(NoteConsumptionStatus::ConsumableWithAuthorization)),
                    Err(ReclaimError::ReclaimHeightNotReached { reclaim_height, .. }) => {
                        Ok(Some(NoteConsumptionStatus::ConsumableAfter(reclaim_height)))
                    },
                    Err(err) => Ok(Some(NoteConsumptionStatus::NeverConsumable(Box::new(err)))),
                }
            },

            // the consumption status of any other note cannot be determined by the static analysis,
            // further checks are necessary.
            _ => Ok(None),
        }
    }
}

// NUM STORAGE ITEMS
// ================================================================================================

/// The number of storage items a [`StandardNote`] accepts.
///
/// A note script asserts the size of the storage it is handed, and some scripts accept more than
/// one size: they branch on it, or hold a variable-length tail. This is the set of sizes one of
/// them accepts, so that a caller can check a note against it instead of comparing against a
/// single constant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumStorageItems {
    /// The note holds exactly this many storage items.
    Exact(usize),
    /// The note holds any number of storage items in this inclusive range.
    Range { min: usize, max: usize },
    /// The note holds a number of storage items accepted by any of these, and by none of the
    /// sizes in between them.
    AnyOf(&'static [NumStorageItems]),
}

impl NumStorageItems {
    /// Returns `true` if `num_items` is one of the accepted numbers of storage items.
    pub fn accepts(&self, num_items: usize) -> bool {
        match self {
            Self::Exact(expected) => num_items == *expected,
            Self::Range { min, max } => (*min..=*max).contains(&num_items),
            Self::AnyOf(accepted) => accepted.iter().any(|accepted| accepted.accepts(num_items)),
        }
    }
}

// HELPER FUNCTIONS
// ================================================================================================

/// Decodes an optional block height stored as a single storage item, where zero encodes `None`.
///
/// `error_msg` names the field being decoded so that a caller can tell the heights apart.
pub(crate) fn decode_optional_block_height(
    item: Felt,
    error_msg: &'static str,
) -> Result<Option<BlockNumber>, NoteError> {
    if item == Felt::ZERO {
        return Ok(None);
    }

    let height: u32 = item
        .as_canonical_u64()
        .try_into()
        .map_err(|e| NoteError::other_with_source(error_msg, e))?;

    Ok(Some(BlockNumber::from(height)))
}

// HELPER STRUCTURES
// ================================================================================================

/// Describes if a note could be consumed under a specific conditions: target account state
/// and block height.
///
/// The status does not account for any authorization that may be required to consume the
/// note. It reports an account that cannot pay the transaction's fees only when the execution
/// reaches the fee payment.
#[derive(Debug)]
pub enum NoteConsumptionStatus {
    /// The note can be consumed by the account at the specified block height.
    Consumable,
    /// The note can be consumed by the account after the required block height is achieved.
    ConsumableAfter(BlockNumber),
    /// The note can be consumed by the account if proper authorization is provided.
    ConsumableWithAuthorization,
    /// The note executes, but the account's vault holds less of the fee asset than the
    /// transaction's fees, so the note may be consumable once the account holds more of it.
    InsufficientFee,
    /// The note cannot be consumed by the account at the specified conditions (i.e., block
    /// height and account state).
    UnconsumableConditions,
    /// The note cannot be consumed by the specified account under any conditions.
    NeverConsumable(Box<dyn Error + Send + Sync + 'static>),
}

impl Clone for NoteConsumptionStatus {
    fn clone(&self) -> Self {
        match self {
            NoteConsumptionStatus::Consumable => NoteConsumptionStatus::Consumable,
            NoteConsumptionStatus::ConsumableAfter(block_height) => {
                NoteConsumptionStatus::ConsumableAfter(*block_height)
            },
            NoteConsumptionStatus::ConsumableWithAuthorization => {
                NoteConsumptionStatus::ConsumableWithAuthorization
            },
            NoteConsumptionStatus::InsufficientFee => NoteConsumptionStatus::InsufficientFee,
            NoteConsumptionStatus::UnconsumableConditions => {
                NoteConsumptionStatus::UnconsumableConditions
            },
            NoteConsumptionStatus::NeverConsumable(error) => {
                let err = error.to_string();
                NoteConsumptionStatus::NeverConsumable(err.into())
            },
        }
    }
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;
    use miden_protocol::note::{NoteAssets, NoteType, PartialNoteMetadata};
    use miden_protocol::testing::account_id::ACCOUNT_ID_SENDER;
    use miden_protocol::{MAX_NOTE_STORAGE_ITEMS, Word};

    use super::*;

    /// A MINT note holds exactly 13 items when it creates a private output note, and 20 or more
    /// when it creates a public one, so the sizes in between are the only invalid ones below the
    /// protocol limit.
    #[test]
    fn mint_accepts_both_the_private_and_the_public_storage_sizes() {
        for num_items in [MintNote::NUM_STORAGE_ITEMS_PRIVATE, 20, 21, MAX_NOTE_STORAGE_ITEMS] {
            assert!(
                StandardNote::MINT.num_storage_items().accepts(num_items),
                "{num_items} items should be accepted"
            );
        }

        for num_items in [0, 12, 14, 19, MAX_NOTE_STORAGE_ITEMS + 1] {
            assert!(
                !StandardNote::MINT.num_storage_items().accepts(num_items),
                "{num_items} items should be rejected"
            );
        }
    }

    /// The config notes size their storage per action, and the sizes no action uses must be
    /// rejected even when they fall between the bounds.
    #[test]
    fn config_notes_accept_only_the_sizes_their_actions_use() {
        for (note, accepted, rejected) in [
            (StandardNote::OWNER_CONFIG, [1, 3].as_slice(), [0, 2, 4].as_slice()),
            (StandardNote::RBAC_CONFIG, [2, 3, 4].as_slice(), [0, 1, 5].as_slice()),
            (
                StandardNote::FAUCET_METADATA_CONFIG,
                [2, 32].as_slice(),
                [0, 3, 31, 33].as_slice(),
            ),
        ] {
            for &num_items in accepted {
                assert!(
                    note.num_storage_items().accepts(num_items),
                    "{} should accept {num_items} items",
                    note.name()
                );
            }

            for &num_items in rejected {
                assert!(
                    !note.num_storage_items().accepts(num_items),
                    "{} should reject {num_items} items",
                    note.name()
                );
            }
        }
    }

    /// A note of fixed layout reports its size as exact, so no other size is accepted.
    #[test]
    fn fixed_size_notes_report_an_exact_size() {
        for (note, num_items) in [
            (StandardNote::P2ID, P2idNote::NUM_STORAGE_ITEMS),
            (StandardNote::P2IDE, P2ideNote::NUM_STORAGE_ITEMS),
            (StandardNote::TX_FEE, TxFeeNote::NUM_STORAGE_ITEMS),
        ] {
            assert_eq!(note.num_storage_items(), NumStorageItems::Exact(num_items));
            assert!(!note.num_storage_items().accepts(num_items + 1));
        }
    }

    /// An account that is both the target and the reclaimer consumes the note as the target, so the
    /// reclaim height does not delay it.
    #[test]
    fn p2ide_target_that_is_the_reclaimer_ignores_the_reclaim_height() {
        let account_id = AccountId::try_from(ACCOUNT_ID_SENDER).unwrap();
        let status = |reclaim_height: Option<u32>, timelock_height: Option<u32>| {
            let storage = P2ideNoteStorage::new(
                account_id,
                account_id,
                reclaim_height.map(BlockNumber::from),
                timelock_height.map(BlockNumber::from),
            );
            let note = Note::new(
                NoteAssets::default(),
                PartialNoteMetadata::new(account_id, NoteType::Public),
                storage.into_recipient(Word::empty()),
            );
            StandardNote::P2IDE.is_consumable(&note, account_id, BlockNumber::from(3u32))
        };

        for reclaim_height in [None, Some(2), Some(5)] {
            assert_matches!(
                status(reclaim_height, None),
                Some(NoteConsumptionStatus::ConsumableWithAuthorization)
            );
            assert_matches!(
                status(reclaim_height, Some(4)),
                Some(NoteConsumptionStatus::ConsumableAfter(height)) if height == 4u32.into()
            );
        }
    }
}
