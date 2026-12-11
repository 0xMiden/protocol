use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::num::NonZeroU32;

use miden_protocol::account::component::{AccountComponentCode, AccountComponentMetadata};
use miden_protocol::account::{
    AccountComponent,
    AccountComponentName,
    AccountProcedureRoot,
    StorageMap,
    StorageMapKey,
    StorageSlot,
    StorageSlotName,
};
use miden_protocol::asset::AssetAmount;
use miden_protocol::block::BlockNumber;
use miden_protocol::crypto::SequentialCommit;
use miden_protocol::errors::AccountError;
use miden_protocol::transaction::{LogTopic, TransactionSummary, TransactionSummaryUserParams};
use miden_protocol::utils::sync::LazyLock;
use miden_protocol::{EMPTY_WORD, Felt, WORD_SIZE, Word, ZERO};

use super::approver::key_set_slots;
use super::{Approver, ApproverSet, FeeConversionInfo};
use crate::account::account_component_package;
use crate::procedure_root;

account_component_package!(MULTISIG_PACKAGE, "miden-standards-auth-multisig.masp");

// PROCEDURE ROOTS
// ================================================================================================

/// MASL library namespace used for procedure-root lookups. Distinct from [`AuthMultisig::NAME`],
/// which mirrors the standards-side MASM module path.
const MULTISIG_LIBRARY_PATH: &str = "miden::standards::components::auth::multisig";

// Initialize the procedure root of the `set_procedure_threshold` procedure only once. It gates
// edits to per-procedure overrides, so [`AuthMultisig::new`] uses it to reject overrides that
// exceed its own threshold.
procedure_root!(
    MULTISIG_SET_PROCEDURE_THRESHOLD,
    MULTISIG_LIBRARY_PATH,
    AuthMultisig::SET_PROCEDURE_THRESHOLD_PROC_NAME,
    AuthMultisig::code()
);

// CONSTANTS
// ================================================================================================

pub(super) static THRESHOLD_CONFIG_SLOT_NAME: LazyLock<StorageSlotName> = LazyLock::new(|| {
    StorageSlotName::new("miden::standards::auth::multisig::threshold_config")
        .expect("storage slot name should be valid")
});

pub(super) static APPROVER_PUBKEYS_SLOT_NAME: LazyLock<StorageSlotName> = LazyLock::new(|| {
    StorageSlotName::new("miden::standards::auth::multisig::approver_public_keys")
        .expect("storage slot name should be valid")
});

pub(super) static APPROVER_SCHEME_ID_SLOT_NAME: LazyLock<StorageSlotName> = LazyLock::new(|| {
    StorageSlotName::new("miden::standards::auth::multisig::approver_schemes")
        .expect("storage slot name should be valid")
});

pub(super) static EXECUTED_TRANSACTIONS_SLOT_NAME: LazyLock<StorageSlotName> =
    LazyLock::new(|| {
        StorageSlotName::new("miden::standards::auth::multisig::executed_transactions")
            .expect("storage slot name should be valid")
    });

static PROCEDURE_THRESHOLDS_SLOT_NAME: LazyLock<StorageSlotName> = LazyLock::new(|| {
    StorageSlotName::new("miden::standards::auth::multisig::procedure_thresholds")
        .expect("storage slot name should be valid")
});

/// Topic of the log the multisig auth components emit with the total fee as its content.
static FEE_PAID_TOPIC: LazyLock<LogTopic> =
    LazyLock::new(|| LogTopic::from_name("miden::standards::auth::multisig::fee_paid"));

// MULTISIG AUTHENTICATION COMPONENT
// ================================================================================================

/// Configuration for [`AuthMultisig`] component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthMultisigConfig {
    approver_set: ApproverSet,
    proc_thresholds: BTreeMap<AccountProcedureRoot, u32>,
}

impl AuthMultisigConfig {
    /// Creates a new configuration from the given approver set.
    pub fn new(approver_set: ApproverSet) -> Self {
        Self {
            approver_set,
            proc_thresholds: BTreeMap::new(),
        }
    }

    /// Attaches a per-procedure threshold map. Each procedure threshold must be at least 1 and
    /// at most the number of approvers.
    pub fn with_proc_thresholds(
        mut self,
        proc_thresholds: Vec<(AccountProcedureRoot, u32)>,
    ) -> Result<Self, AccountError> {
        let num_approvers = self.approver_set.approvers().len() as u32;
        let mut thresholds = BTreeMap::new();
        for (proc_root, threshold) in proc_thresholds {
            if threshold == 0 {
                return Err(AccountError::other("procedure threshold must be at least 1"));
            }
            if threshold > num_approvers {
                return Err(AccountError::other(
                    "procedure threshold cannot be greater than number of approvers",
                ));
            }
            // The map keys the threshold by procedure root, so a repeated root is a caller mistake
            // rather than a silent overwrite.
            if thresholds.insert(proc_root, threshold).is_some() {
                return Err(AccountError::other(
                    "duplicate procedure roots are not allowed in the procedure threshold map",
                ));
            }
        }
        self.proc_thresholds = thresholds;
        Ok(self)
    }

    pub fn approver_set(&self) -> &ApproverSet {
        &self.approver_set
    }

    pub fn approvers(&self) -> &[Approver] {
        self.approver_set.approvers()
    }

    pub fn default_threshold(&self) -> u32 {
        self.approver_set.threshold().get()
    }

    pub fn proc_thresholds(&self) -> &BTreeMap<AccountProcedureRoot, u32> {
        &self.proc_thresholds
    }
}

/// An [`AccountComponent`] implementing a multisig authentication.
///
/// It enforces a threshold of approver signatures for every transaction, with optional
/// per-procedure threshold overrides.
///
/// # Auth args
///
/// The transaction's auth args are the commitment to [`MultisigAuthArgs`].
///
/// # Fees
///
/// After verifying the approver signatures, `auth_tx_multisig` pays the transaction fee via
/// `miden::standards::fee::pay_fee`: it creates a public TX_FEE note (see
/// [`TxFeeNote`](crate::note::TxFeeNote)) funded from the account's vault, so on
/// fee-charging chains the account must hold a sufficient balance of the native fee asset. The
/// conversion info from the auth args must name the reference block's fee asset at rate 1/1 (see
/// [`FeeConversionInfo::one_to_one`](super::FeeConversionInfo::one_to_one)). On chains with a
/// zero verification base fee no note is created.
///
/// The fee note is created after the transaction summary, so the approvers do not sign the exact
/// fee, which is only known when the transaction executes. They sign a fee cap instead: unless
/// the auth args set one with [`MultisigAuthArgs::with_max_fee`], the auth procedure estimates
/// the fee without creating any note and binds the estimate, which the signed execution passes
/// back, optionally scaled with [`MultisigAuthArgs::with_fee_margin_percent`]. The transaction
/// fails if the
/// fee and the sponsorships of its network output notes together exceed the cap. Signatures
/// collected over a long period therefore stay valid when the fee changes, as long as it stays
/// within the cap.
///
/// Because the transaction summary binds the cap and not the paid amount, the auth procedure
/// emits the total of the fee and the sponsorships as a transaction log under
/// [`AuthMultisig::fee_paid_topic`]. A party that holds the summary but did not execute the
/// transaction, such as another approver, reads the log from the proven transaction to derive
/// the new account state. The log is emitted after the summary, so it is not among the
/// summary's logs and it counts toward the transaction's log limits: a transaction whose other
/// logs already reach a limit fails once it is signed.
///
/// # Expiration
///
/// Two independent expirations apply, and the earlier one ends the transaction's validity.
///
/// The approval expiration defines how long the signature stays usable. It is set with
/// [`MultisigAuthArgs::with_approval_expiration_delta`] and is measured from the block the
/// summary binds, and is bound by the summary itself.
///
/// The transaction's own expiration delta is a freshness bound: a procedure that reads mutable
/// foreign state through FPI caps how stale that read may be.
///
/// Neither is set by default: the signatures of an approval without an expiration stay usable for
/// as long as the summary they cover can be reproduced.
///
/// # Privacy
///
/// Approvers' public keys and signatures are visible to the transaction prover. For ECDSA they
/// are also visible to recipients of the transaction proof; see [`Approver`](super::Approver).
///
/// # Security: private accounts and state withholding
///
/// A private account's state lives off-chain; the chain only holds a commitment to it. Whoever
/// advances the account must share the new state with the other approvers, otherwise those
/// approvers can no longer reconstruct the state behind the on-chain commitment and are
/// permanently locked out (and the signers retaining the state can drain its assets). This is a
/// data-availability problem inherent to private state, not an authorization one: the threshold
/// controls who *can* advance the state, not whether the resulting state is *shared*. A
/// per-procedure threshold of one lets a single approver do this; more generally, any quorum
/// smaller than the full approver set can advance the state and withhold it from the excluded
/// approvers.
///
/// The only configurations that fully prevent withholding are a public account (state is on-chain,
/// so nothing can be withheld), unanimity (`threshold == number of approvers`, so every approver
/// signs and therefore sees every state transition), or pairing the multisig with a guardian via
/// [`AuthGuardedMultisig`](super::AuthGuardedMultisig), whose guardian co-signs every transaction
/// and forwards the new state. For a private `m`-of-`n` wallet among mutually distrusting
/// approvers, prefer the guarded variant. The [`create_multisig_wallet`] helper enforces a related
/// bound: on private accounts it rejects per-procedure thresholds below the default.
///
/// [`create_multisig_wallet`]: crate::account::wallets::create_multisig_wallet
///
/// # Security: growing the signer set does not re-scale overrides
///
/// Per-procedure threshold overrides are absolute signature counts, not ratios. Updating the signer
/// set (via the `update_signers_and_threshold` account procedure) does not re-scale existing
/// overrides: the only cross-check is that each override stays `<= num_approvers`, which keeps it
/// reachable but never raises it. Growing the approver set therefore silently lowers the effective
/// signing ratio of every override (e.g. a `2`-of-`2` override becomes `2`-of-`n`). To preserve the
/// intended security level, re-evaluate the affected overrides and, where appropriate, raise them
/// via `set_procedure_threshold` in the same transaction that grows the signer set.
///
/// # Security: a raised override is only as strong as the threshold of `set_procedure_threshold`
///
/// An override can demand *more* signatures for a sensitive operation than the default, but that
/// extra protection is only as strong as the threshold guarding the procedure that can lower it,
/// `set_procedure_threshold`. That guard is `set_procedure_threshold`'s own override if one is set,
/// otherwise the default threshold; it is *not* necessarily the default. A group meeting that guard
/// can strip a stronger override in two transactions: first they lower it, then, in a later
/// transaction, they run the now-cheaper operation. Two transactions are required because the
/// signatures needed are read from the state as of the start of the transaction, so a lowered
/// override only takes effect in the next one.
///
/// For example, with 5 signers, a default of 2, `set_procedure_threshold` left at the default, and
/// a transfer requiring 4: two signers cannot transfer directly, but they can lower the transfer's
/// override to 2 in one transaction and transfer in the next.
///
/// It follows that setting an override higher than the threshold of `set_procedure_threshold`
/// (which may be the default) is pointless, because the excess signatures can always be removed by
/// that smaller group. To make a raised override hold, raise `set_procedure_threshold`'s own
/// threshold to at least that value, so undoing the protection costs as many signatures as the
/// operation it guards. [`AuthMultisig::new`] enforces this by rejecting any configuration whose
/// override exceeds the threshold of `set_procedure_threshold`. Note that
/// `update_signers_and_threshold` can also weaken an override by growing the signer set (see
/// above), so protect it the same way where relevant.
///
/// # Security: a lowered override authorizes changes to the procedure's output notes
///
/// The transaction threshold is derived only from the called account procedures, but a
/// transaction script can also change output notes without calling one: it can add attachments to
/// any output note, and add assets that were removed from the vault but not yet placed in a note.
/// These changes do not raise the threshold, so an override below the default lets that smaller
/// group of approvers also change the notes the procedure creates.
///
/// For example, a procedure with an override of 1 creates a note with a fixed recipient and
/// asset. A single approver can still add a secret attachment that the recipient cannot
/// reconstruct, so the recipient cannot consume the note. Or the approver can add a
/// [`NetworkAccountTarget`](crate::note::NetworkAccountTarget) attachment, which makes the account
/// fund a fee sponsorship for a network account the approver chooses.
///
/// To prevent this, a procedure with a lowered override should seal every note it creates with
/// `miden::protocol::output_note::seal`, after it adds its own assets and attachments. A sealed
/// note rejects further assets and attachments. The auth procedure cannot check this, so the
/// protection holds only when the procedure itself seals its notes.
#[derive(Debug)]
pub struct AuthMultisig {
    config: AuthMultisigConfig,
}

impl AuthMultisig {
    /// The name of the component.
    pub const NAME: &'static str = "miden::standards::auth::multisig";

    /// The name of the procedure that edits per-procedure threshold overrides.
    const SET_PROCEDURE_THRESHOLD_PROC_NAME: &'static str = "set_procedure_threshold";

    /// Returns the canonical [`AccountComponentName`] of this component.
    pub const fn name() -> AccountComponentName {
        AccountComponentName::from_static_str(Self::NAME)
    }

    /// Returns the [`AccountComponentCode`] of this component.
    pub fn code() -> &'static AccountComponentCode {
        &MULTISIG_PACKAGE.code
    }

    /// Returns the procedure root of the `set_procedure_threshold` account procedure.
    pub fn set_procedure_threshold_root() -> AccountProcedureRoot {
        *MULTISIG_SET_PROCEDURE_THRESHOLD
    }

    /// Creates a new [`AuthMultisig`] component from the provided configuration.
    ///
    /// # Errors
    ///
    /// Returns an error if a per-procedure override exceeds the threshold that guards
    /// `set_procedure_threshold` (its own override if set, otherwise the default threshold). Such
    /// an override is not enforceable, since a group meeting that lower threshold can strip it
    /// via `set_procedure_threshold`; see the type-level security notes.
    pub fn new(config: AuthMultisigConfig) -> Result<Self, AccountError> {
        // The threshold that must be met to edit overrides via `set_procedure_threshold`: its own
        // override if configured, otherwise the default threshold.
        let setter_threshold = config
            .proc_thresholds()
            .get(&Self::set_procedure_threshold_root())
            .copied()
            .unwrap_or_else(|| config.default_threshold());

        for &threshold in config.proc_thresholds().values() {
            if threshold > setter_threshold {
                return Err(AccountError::other(format!(
                    "per-procedure threshold override of {threshold} exceeds the threshold of \
                     {setter_threshold} that guards set_procedure_threshold; such an override can \
                     be removed by a smaller quorum. Raise the set_procedure_threshold override to \
                     at least {threshold} to make it enforceable"
                )));
            }
        }

        Ok(Self { config })
    }

    /// Returns the [`StorageSlotName`] where the threshold configuration is stored.
    pub fn threshold_config_slot() -> &'static StorageSlotName {
        &THRESHOLD_CONFIG_SLOT_NAME
    }

    /// Returns the [`StorageSlotName`] where the approver public keys are stored.
    pub fn approver_public_keys_slot() -> &'static StorageSlotName {
        &APPROVER_PUBKEYS_SLOT_NAME
    }

    // Returns the [`StorageSlotName`] where the approver scheme IDs are stored.
    pub fn approver_scheme_ids_slot() -> &'static StorageSlotName {
        &APPROVER_SCHEME_ID_SLOT_NAME
    }

    /// Returns the [`StorageSlotName`] where the executed transactions are stored.
    pub fn executed_transactions_slot() -> &'static StorageSlotName {
        &EXECUTED_TRANSACTIONS_SLOT_NAME
    }

    /// Returns the [`StorageSlotName`] where the procedure thresholds are stored.
    pub fn procedure_thresholds_slot() -> &'static StorageSlotName {
        &PROCEDURE_THRESHOLDS_SLOT_NAME
    }

    /// Returns the topic of the log that the multisig auth components emit once the transaction
    /// fee is paid.
    ///
    /// The log's content is the single word `[total_fee, 0, 0, 0]`, where `total_fee` is the
    /// transaction fee plus the sponsorships of the transaction's network output notes, in the
    /// native fee asset. It is emitted on every authenticated transaction, with a total of zero
    /// if nothing was paid.
    ///
    /// The log is the last one of the transaction. Other account code can emit logs under the
    /// same topic, so a reader must take the last log and not the first one with this topic.
    pub fn fee_paid_topic() -> LogTopic {
        *FEE_PAID_TOPIC
    }

    /// Returns the [`AccountComponentMetadata`] for this component.
    pub fn component_metadata() -> AccountComponentMetadata {
        MULTISIG_PACKAGE.metadata.clone()
    }
}

impl From<AuthMultisig> for AccountComponent {
    fn from(multisig: AuthMultisig) -> Self {
        let mut storage_slots = Vec::with_capacity(5);

        // Threshold config slot (value: [threshold, num_approvers, 0, 0])
        let num_approvers = multisig.config.approvers().len() as u32;
        storage_slots.push(StorageSlot::with_value(
            AuthMultisig::threshold_config_slot().clone(),
            Word::from([multisig.config.default_threshold(), num_approvers, 0, 0]),
        ));

        // Approver public key and scheme id slots (maps keyed by the approver index)
        storage_slots.extend(key_set_slots(
            AuthMultisig::approver_public_keys_slot(),
            AuthMultisig::approver_scheme_ids_slot(),
            multisig.config.approvers(),
        ));

        // Executed transactions slot (map)
        let executed_transactions = StorageMap::default();
        storage_slots.push(StorageSlot::with_map(
            AuthMultisig::executed_transactions_slot().clone(),
            executed_transactions,
        ));

        // Procedure thresholds slot (map: PROC_ROOT -> threshold)
        let proc_threshold_roots = StorageMap::with_entries(
            multisig.config.proc_thresholds().iter().map(|(proc_root, threshold)| {
                (StorageMapKey::from_raw(proc_root.as_word()), Word::from([*threshold, 0, 0, 0]))
            }),
        )
        .unwrap();
        storage_slots.push(StorageSlot::with_map(
            AuthMultisig::procedure_thresholds_slot().clone(),
            proc_threshold_roots,
        ));

        let metadata = AuthMultisig::component_metadata();

        AccountComponent::new(AuthMultisig::code().clone(), storage_slots, metadata).expect(
            "Multisig auth component should satisfy the requirements of a valid account component",
        )
    }
}

// MULTISIG AUTH ARGS
// ================================================================================================

/// The inputs the multisig authentication components receive through the transaction's auth args.
///
/// ```text
/// AUTH_ARGS: [[bound_block_num, approval_expiration_block_num, max_fee, 0], SALT, CONVERSION_INFO]
/// ```
///
/// # Max fee
///
/// The approvers sign a fee cap, bound into the transaction summary, rather than the exact fee,
/// which is only known when the transaction executes. The cap is set in one of two ways:
///
/// - With no max fee (the default), the auth procedure estimates the fee on the current execution
///   and binds the estimate. This is what the unsigned execution run to obtain the summary does;
///   [`Self::with_estimated_max_fee`] then yields the auth args of the signed execution and the
///   summary to sign, with a margin on top of the estimate.
/// - With a max fee, the auth procedure binds it as is. The signed execution must pass the cap the
///   approvers signed, or its summary differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MultisigAuthArgs {
    bound_block_num: BlockNumber,
    approval_expiration_block_num: Option<BlockNumber>,
    max_fee: AssetAmount,
    salt: Word,
    conversion_info: Option<FeeConversionInfo>,
}

/// The index of the max fee among the transaction summary's user parameters.
const MAX_FEE_USER_PARAM_INDEX: usize = 1;

/// The fee margin is a percentage: 100 keeps the max fee as is.
const FEE_MARGIN_PERCENT_DENOMINATOR: u128 = 100;

impl MultisigAuthArgs {
    /// Creates new multisig auth args binding the summary to the given block.
    ///
    /// The signers approve a transaction summary that commits to `bound_block_num`, so the party
    /// executing the transaction must pass the same block number, no matter how far the chain has
    /// advanced since. The block must be at or before the transaction's reference block and must
    /// be tracked by the transaction's partial blockchain, since that is the only way the kernel
    /// can read its commitment.
    ///
    /// The approval does not expire unless [`Self::with_approval_expiration_delta`] sets an
    /// expiration.
    ///
    /// `salt` is bound by the transaction summary and is what makes otherwise identical
    /// transactions distinguishable, which is what the replay protection of the multisig
    /// components relies on. It should be chosen at random.
    ///
    /// No max fee is set, so the auth procedure estimates it; see [`Self::with_max_fee`].
    pub fn new(bound_block_num: BlockNumber, salt: Word) -> Self {
        Self {
            bound_block_num,
            approval_expiration_block_num: None,
            max_fee: AssetAmount::ZERO,
            salt,
            conversion_info: None,
        }
    }

    /// Returns new multisig auth args whose approval expires `delta` blocks after the bound block.
    ///
    /// The transaction must be included by block `bound_block_num + delta`. The expiration is bound
    /// by the transaction summary, so the party executing the transaction can neither shorten nor
    /// extend it.
    ///
    /// # Errors
    ///
    /// Returns an error if `bound_block_num + delta` exceeds [`BlockNumber::MAX`].
    pub fn with_approval_expiration_delta(
        mut self,
        delta: NonZeroU32,
    ) -> Result<Self, AccountError> {
        let expiration_block_num =
            self.bound_block_num.as_u32().checked_add(delta.get()).ok_or_else(|| {
                AccountError::other(
                    "approval expiration block number exceeds the maximum block number",
                )
            })?;

        self.approval_expiration_block_num = Some(BlockNumber::from(expiration_block_num));
        Ok(self)
    }

    /// Returns new multisig auth args carrying the conversion info the fee payment needs.
    ///
    /// Must be [`FeeConversionInfo::one_to_one`] built with the reference block's fee faucet.
    /// Anything else, or no conversion info at all, aborts on chains that charge a non-zero
    /// verification base fee.
    #[must_use]
    pub fn with_conversion_info(mut self, conversion_info: FeeConversionInfo) -> Self {
        self.conversion_info = Some(conversion_info);
        self
    }

    /// Returns new multisig auth args with the given max fee, in the native fee asset, which the
    /// auth procedure binds instead of estimating one; a zero `max_fee` requests the estimate.
    #[must_use]
    pub fn with_max_fee(mut self, max_fee: AssetAmount) -> Self {
        self.max_fee = max_fee;
        self
    }

    /// Returns new multisig auth args whose max fee is the current one scaled by
    /// `fee_margin_percent`, rounded up: 150 adds half of it on top.
    ///
    /// Typically applied to the estimate read with [`Self::with_max_fee_from_summary`]. Since the
    /// summary binds the max fee, a scaled cap yields a different summary: execute the transaction
    /// once more with the returned auth args to obtain the summary to sign.
    ///
    /// # Errors
    ///
    /// Returns an error if `fee_margin_percent` is zero or the scaled max fee exceeds
    /// [`AssetAmount::MAX`].
    pub fn with_fee_margin_percent(self, fee_margin_percent: u32) -> Result<Self, AccountError> {
        if fee_margin_percent == 0 {
            return Err(AccountError::other("the fee margin percent must be non-zero"));
        }

        let scaled = (u128::from(self.max_fee.as_u64()) * u128::from(fee_margin_percent))
            .div_ceil(FEE_MARGIN_PERCENT_DENOMINATOR);
        let max_fee = u64::try_from(scaled)
            .map_err(|err| {
                AccountError::other_with_source("the scaled max fee does not fit into a u64", err)
            })
            .and_then(|scaled| {
                AssetAmount::new(scaled).map_err(|err| {
                    AccountError::other_with_source(
                        "the scaled max fee exceeds the maximum asset amount",
                        err,
                    )
                })
            })?;

        Ok(self.with_max_fee(max_fee))
    }

    /// Returns new multisig auth args carrying the max fee bound by `summary`, which an execution
    /// without a max fee estimated.
    ///
    /// # Errors
    ///
    /// Returns an error if the max fee the summary binds is not a valid asset amount.
    pub fn with_max_fee_from_summary(
        self,
        summary: &TransactionSummary,
    ) -> Result<Self, AccountError> {
        let max_fee =
            AssetAmount::try_from(summary.user_params().as_elements()[MAX_FEE_USER_PARAM_INDEX])
                .map_err(|err| {
                    AccountError::other_with_source(
                        "the transaction summary does not bind a valid max fee",
                        err,
                    )
                })?;

        Ok(self.with_max_fee(max_fee))
    }

    /// Returns the auth args of the signed execution and the summary the approvers sign, from the
    /// summary an execution without a max fee reported: the estimate it binds is scaled by
    /// `fee_margin_percent` (see [`Self::with_fee_margin_percent`]) and set as the max fee of both.
    ///
    /// The returned summary is the reported one with only its max fee replaced, so no further
    /// execution is needed before signing; executing with the returned auth args reproduces it.
    ///
    /// # Errors
    ///
    /// Returns an error if the max fee the summary binds is not a valid asset amount, or if the
    /// margin is zero or scales it beyond [`AssetAmount::MAX`].
    pub fn with_estimated_max_fee(
        self,
        summary: &TransactionSummary,
        fee_margin_percent: u32,
    ) -> Result<(Self, TransactionSummary), AccountError> {
        let auth_args = self
            .with_max_fee_from_summary(summary)?
            .with_fee_margin_percent(fee_margin_percent)?;

        let mut user_params = *summary.user_params().as_elements();
        user_params[MAX_FEE_USER_PARAM_INDEX] = Felt::from(auth_args.max_fee());
        let summary = TransactionSummary::new(
            summary.account_delta().clone(),
            summary.input_notes().clone(),
            summary.output_notes().clone(),
            summary.code_patch().clone(),
            summary.block_number(),
            summary.block_commitment(),
            summary.expiration_delta(),
            TransactionSummaryUserParams::new(user_params),
            summary.logs().clone(),
        );

        Ok((auth_args, summary))
    }

    // PUBLIC ACCESSORS
    // --------------------------------------------------------------------------------------------

    /// Returns the number of the block the transaction summary binds.
    pub fn bound_block_num(&self) -> BlockNumber {
        self.bound_block_num
    }

    /// Returns the first reference block at which the approvers' signatures are no longer valid,
    /// or `None` if the approval does not expire.
    pub fn approval_expiration_block_num(&self) -> Option<BlockNumber> {
        self.approval_expiration_block_num
    }

    /// Returns the salt bound by the transaction summary.
    pub fn salt(&self) -> Word {
        self.salt
    }

    /// Returns the maximum fee the transaction may pay, in the native fee asset, or zero if the
    /// auth procedure estimates it.
    pub fn max_fee(&self) -> AssetAmount {
        self.max_fee
    }

    /// Returns the fee conversion info, or `None` if none was committed - in which case the fee
    /// payment aborts on fee-charging chains.
    pub fn conversion_info(&self) -> Option<FeeConversionInfo> {
        self.conversion_info
    }
}

impl SequentialCommit for MultisigAuthArgs {
    type Commitment = Word;

    fn to_elements(&self) -> Vec<Felt> {
        let conversion_info = self.conversion_info.map_or(EMPTY_WORD, |info| info.to_word());
        let approval_expiration = self.approval_expiration_block_num.map_or(Felt::ZERO, Felt::from);

        let mut elements = Vec::with_capacity(3 * WORD_SIZE);
        elements.extend([
            Felt::from(self.bound_block_num),
            approval_expiration,
            Felt::from(self.max_fee),
            ZERO,
        ]);
        elements.extend(self.salt.iter());
        elements.extend(conversion_info.iter());
        elements
    }
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use miden_protocol::account::auth::AuthSecretKey;
    use miden_protocol::account::{AccountBuilder, auth};

    use super::*;
    use crate::account::wallets::BasicWallet;

    /// Test multisig component setup with various configurations
    #[test]
    fn test_multisig_component_setup() {
        // Create test secret keys
        let sec_key_1 = AuthSecretKey::new_falcon512_eidos();
        let sec_key_2 = AuthSecretKey::new_falcon512_eidos();
        let sec_key_3 = AuthSecretKey::new_falcon512_eidos();

        // Create approvers list for multisig config
        let approvers = vec![
            Approver::new(sec_key_1.public_key().to_commitment(), sec_key_1.auth_scheme()),
            Approver::new(sec_key_2.public_key().to_commitment(), sec_key_2.auth_scheme()),
            Approver::new(sec_key_3.public_key().to_commitment(), sec_key_3.auth_scheme()),
        ];

        let threshold = 2u32;

        // Create multisig component
        let approver_set =
            ApproverSet::new(approvers.clone(), threshold).expect("invalid approver set");
        let multisig_component = AuthMultisig::new(AuthMultisigConfig::new(approver_set))
            .expect("multisig component creation failed");

        // Build account with multisig component
        let account = AccountBuilder::new([0; 32])
            .with_component(multisig_component)
            .with_component(BasicWallet)
            .build()
            .expect("account building failed");

        // Verify config slot: [threshold, num_approvers, 0, 0]
        let config_slot = account
            .storage()
            .get_item(AuthMultisig::threshold_config_slot())
            .expect("config storage slot access failed");
        assert_eq!(config_slot, Word::from([threshold, approvers.len() as u32, 0, 0]));

        // Verify approver pub keys slot
        for (i, approver) in approvers.iter().enumerate() {
            let stored_pub_key = account
                .storage()
                .get_map_item(
                    AuthMultisig::approver_public_keys_slot(),
                    StorageMapKey::from_index(i as u32),
                )
                .expect("approver public key storage map access failed");
            assert_eq!(stored_pub_key, Word::from(approver.pub_key()));
        }

        // Verify approver scheme IDs slot
        for (i, approver) in approvers.iter().enumerate() {
            let stored_scheme_id = account
                .storage()
                .get_map_item(
                    AuthMultisig::approver_scheme_ids_slot(),
                    StorageMapKey::from_index(i as u32),
                )
                .expect("approver scheme ID storage map access failed");
            assert_eq!(stored_scheme_id, Word::from([approver.auth_scheme() as u32, 0, 0, 0]));
        }
    }

    /// Test multisig component with minimum threshold (1 of 1)
    #[test]
    fn test_multisig_component_minimum_threshold() {
        let pub_key = AuthSecretKey::new_ecdsa_k256_keccak().public_key().to_commitment();
        let approvers = vec![Approver::new(pub_key, auth::AuthScheme::EcdsaK256Keccak)];
        let threshold = 1u32;

        let approver_set =
            ApproverSet::new(approvers.clone(), threshold).expect("invalid approver set");
        let multisig_component = AuthMultisig::new(AuthMultisigConfig::new(approver_set))
            .expect("multisig component creation failed");

        let account = AccountBuilder::new([0; 32])
            .with_component(multisig_component)
            .with_component(BasicWallet)
            .build()
            .expect("account building failed");

        // Verify storage layout
        let config_slot = account
            .storage()
            .get_item(AuthMultisig::threshold_config_slot())
            .expect("config storage slot access failed");
        assert_eq!(config_slot, Word::from([threshold, approvers.len() as u32, 0, 0]));

        let stored_pub_key = account
            .storage()
            .get_map_item(AuthMultisig::approver_public_keys_slot(), StorageMapKey::from_index(0))
            .expect("approver pub keys storage map access failed");
        assert_eq!(stored_pub_key, Word::from(pub_key));

        let stored_scheme_id = account
            .storage()
            .get_map_item(AuthMultisig::approver_scheme_ids_slot(), StorageMapKey::from_index(0))
            .expect("approver scheme IDs storage map access failed");
        assert_eq!(
            stored_scheme_id,
            Word::from([auth::AuthScheme::EcdsaK256Keccak as u32, 0, 0, 0])
        );
    }

    /// Test that a per-procedure threshold exceeding the number of approvers is rejected.
    #[test]
    fn test_proc_threshold_too_high() {
        let pub_key = AuthSecretKey::new_ecdsa_k256_keccak().public_key().to_commitment();
        let approvers = vec![Approver::new(pub_key, auth::AuthScheme::EcdsaK256Keccak)];
        let approver_set = ApproverSet::new(approvers, 1).expect("invalid approver set");

        let result = AuthMultisigConfig::new(approver_set)
            .with_proc_thresholds(vec![(BasicWallet::receive_asset_root(), 2)]);
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("procedure threshold cannot be greater than number of approvers")
        );
    }

    /// Test that an override exceeding the threshold guarding `set_procedure_threshold` (here the
    /// default, since it has no override of its own) is rejected by `AuthMultisig::new`, because a
    /// smaller quorum could lower it.
    #[test]
    fn test_proc_threshold_above_set_procedure_threshold_rejected() {
        let approvers = vec![
            Approver::new(
                AuthSecretKey::new_ecdsa_k256_keccak().public_key().to_commitment(),
                auth::AuthScheme::EcdsaK256Keccak,
            ),
            Approver::new(
                AuthSecretKey::new_ecdsa_k256_keccak().public_key().to_commitment(),
                auth::AuthScheme::EcdsaK256Keccak,
            ),
            Approver::new(
                AuthSecretKey::new_ecdsa_k256_keccak().public_key().to_commitment(),
                auth::AuthScheme::EcdsaK256Keccak,
            ),
        ];
        let approver_set = ApproverSet::new(approvers, 2).expect("invalid approver set");

        // The override (3) is within num_approvers, so `with_proc_thresholds` accepts it, but it
        // exceeds the default threshold (2) that guards `set_procedure_threshold`.
        let config = AuthMultisigConfig::new(approver_set)
            .with_proc_thresholds(vec![(BasicWallet::receive_asset_root(), 3)])
            .expect("an override within num_approvers is accepted by with_proc_thresholds");

        let err = AuthMultisig::new(config).unwrap_err();
        assert!(err.to_string().contains("exceeds the threshold"));
    }

    #[test]
    fn fee_margin_percent_scales_the_max_fee() -> anyhow::Result<()> {
        let auth_args = MultisigAuthArgs::new(BlockNumber::from(1u32), Word::default())
            .with_max_fee(AssetAmount::new(10)?);

        assert_eq!(auth_args.with_fee_margin_percent(150)?.max_fee().as_u64(), 15);
        // rounds up
        assert_eq!(auth_args.with_fee_margin_percent(101)?.max_fee().as_u64(), 11);
        assert!(auth_args.with_fee_margin_percent(0).is_err());

        Ok(())
    }
}
