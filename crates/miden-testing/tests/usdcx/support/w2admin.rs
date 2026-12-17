//! Shared fixtures for the standard-admin suites: the role holders, the production faucet those
//! suites drive, and the readers that inspect the state an admin action leaves behind.

use std::collections::BTreeSet;

use anyhow::{Context, Result};
use miden_protocol::account::{Account, AccountId, RoleSymbol, StorageMapKey};
use miden_protocol::asset::AssetAmount;
use miden_protocol::crypto::rand::EidosRandomCoin;
use miden_protocol::errors::MasmError;
use miden_protocol::note::Note;
use miden_protocol::transaction::ExecutedTransaction;
use miden_protocol::{Felt, Word};
use miden_standards::account::access::PausableStorage;
use miden_standards::account::policies::BlocklistStorage;
use miden_standards::note::config::{
    BlocklistConfig,
    BlocklistConfigNote,
    FaucetMetadataConfig,
    FaucetMetadataConfigNote,
    PauseConfig,
    PauseConfigNote,
};
use miden_tx::TransactionExecutorError;
use miden_usdcx::account::xreserve::{BLK_MANAGER_ROLE, DOM_PAUSER_ROLE};
use miden_usdcx::note::xreserve_admin::XReserveMinBurnAmountNote;

use super::{ProductionFaucet, setup_production_faucet, test_account_id};

// PRODUCTION CONSTANTS
// ================================================================================================

/// Number of note-script roots in the production allowlist.
pub const PRODUCTION_ALLOWLIST_ROOTS: usize = 12;

/// The `DOM_PAUSER` role symbol felt the retired `pause_admin.masm` hard-coded. The role identity
/// had to survive the move from a MASM literal into the procedure-role map, so it is pinned here as
/// a literal rather than read from a file that no longer exists.
pub const DOM_PAUSER_ROLE_FELT: u64 = 728_098_706_988_649;

/// The `BLK_MANAGER` role symbol felt the retired `blocklist_admin.masm` hard-coded.
pub const BLK_MANAGER_ROLE_FELT: u64 = 7_907_587_873_290_749;

// ROLE HOLDERS
// ================================================================================================
// The production builder seeds ADMIN = ATTEST_ADMIN = id(1), DOM_PAUSER = id(2),
// DOM_UNPAUSER = id(3), BLK_MANAGER = id(4).

/// The bootstrap administrator — the sole member of the built-in `ADMIN` role, which is the
/// faucet's only authority handle.
pub fn admin_holder() -> AccountId {
    test_account_id(1)
}
/// The Domain pauser: the only identity the role map lets pause.
pub fn pauser_holder() -> AccountId {
    test_account_id(2)
}
/// The Domain unpauser: the only identity the role map lets unpause.
pub fn unpauser_holder() -> AccountId {
    test_account_id(3)
}
/// The external blocklist administrator: the only identity the role map lets block or unblock.
pub fn blocklist_holder() -> AccountId {
    test_account_id(4)
}
/// An account holding nothing at all.
pub fn stranger() -> AccountId {
    test_account_id(99)
}

pub fn pauser_symbol() -> RoleSymbol {
    RoleSymbol::new(DOM_PAUSER_ROLE).expect("the Domain pauser role symbol is valid")
}

pub fn blocklist_symbol() -> RoleSymbol {
    RoleSymbol::new(BLK_MANAGER_ROLE).expect("the blocklist administrator role symbol is valid")
}

/// The trap the standard pause gate raises when a paused faucet is asked to mint or burn.
pub fn err_paused() -> MasmError {
    MasmError::from_static_str("the contract is paused")
}

/// The trap the standard role component raises when the sender does not hold the target role's
/// effective administrator role. It is what refuses a grant, a revoke or a re-point sent by the
/// wrong party — including the administrator role itself, for a role that was delegated away.
pub fn err_sender_not_role_admin() -> MasmError {
    MasmError::from_static_str("note sender does not hold the role's admin role")
}

/// The word a set pause flag or a blocked account reads back as.
pub fn set_word() -> Word {
    Word::from([Felt::from(1u32), Felt::ZERO, Felt::ZERO, Felt::ZERO])
}

// THE PRODUCTION FAUCET
// ================================================================================================

/// A production faucet with no bring-up notes — enough for the admin actions, which need neither an
/// attester nor an identifier.
pub fn admin_faucet(
    seed_notes_for: impl FnOnce(AccountId) -> Vec<Note>,
) -> Result<ProductionFaucet> {
    setup_production_faucet(0, |_recipient, faucet_id| seed_notes_for(faucet_id))
}

/// Consumes a committed note against the production faucet.
pub async fn consume(
    pf: &ProductionFaucet,
    note: &Note,
) -> std::result::Result<ExecutedTransaction, TransactionExecutorError> {
    pf.mock_chain
        .build_transaction(pf.faucet_id)
        .authenticated_input_note(note.id())
        .build()
        .expect("building the consume transaction")
        .execute()
        .await
}

/// Consumes a note that must succeed against the production faucet, commits its block, and returns
/// the committed faucet.
pub async fn consume_and_commit(
    pf: &mut ProductionFaucet,
    note: &Note,
    what: &str,
) -> Result<Account> {
    let tx = consume(pf, note).await.map_err(|e| anyhow::anyhow!("{what}: {e}"))?;
    pf.mock_chain.add_pending_executed_transaction(&tx)?;
    pf.mock_chain.prove_next_block()?;
    Ok(pf
        .mock_chain
        .committed_account(pf.faucet_id)
        .with_context(|| format!("reading the committed faucet after {what}"))?
        .clone())
}

// NOTE FACTORIES
// ================================================================================================

/// A deterministic serial number: nothing about these notes' authorization depends on it — the
/// sender carries that — so a fixed draw per seed keeps note ids stable.
pub fn serial(seed: u32) -> Word {
    Word::from([seed, 31, 37, 41])
}

/// A deterministic note rng for the factories that draw their own serial.
pub fn note_rng(seed: u64) -> EidosRandomCoin {
    EidosRandomCoin::new(Word::from([
        Felt::from(seed as u32),
        Felt::from((seed >> 32) as u32),
        Felt::from(23u32),
        Felt::from(29u32),
    ]))
}

/// The standard pause-action note for `action`, sent by `sender` and tagged for `account`.
pub fn pause_action_note(
    sender: AccountId,
    account: AccountId,
    action: PauseConfig,
    seed: u32,
) -> Result<Note> {
    let note = PauseConfigNote::builder()
        .sender(sender)
        .target(account)
        .config(action)
        .serial_number(serial(seed))
        .build()
        .map_err(|e| anyhow::anyhow!("building the pause action note: {e}"))?;
    Ok(Note::from(note))
}

// STATE READERS
// ================================================================================================

/// The `is_paused` flag word.
pub fn read_paused(account: &Account) -> Result<Word> {
    account
        .storage()
        .get_item(PausableStorage::is_paused_slot())
        .map_err(|e| anyhow::anyhow!("reading the is_paused slot: {e}"))
}

/// The `blocked_accounts[target]` word: `[1,0,0,0]` blocked, empty not blocked.
pub fn read_blocked(account: &Account, target: AccountId) -> Result<Word> {
    let key = Word::from([Felt::ZERO, Felt::ZERO, target.suffix(), target.prefix().as_felt()]);
    account
        .storage()
        .get_map_item(BlocklistStorage::blocked_accounts_slot(), StorageMapKey::new(key))
        .map_err(|e| anyhow::anyhow!("reading blocked_accounts[{target}]: {e}"))
}

/// Every procedure root a built account exposes.
pub fn callable_roots(account: &Account) -> BTreeSet<Word> {
    account.code().procedures().iter().map(|root| Word::from(*root)).collect()
}

// STOCK ADMIN CONFIG NOTES — the pause and blocklist admin surface
// ================================================================================================

/// A deterministic serial number for the stock config notes. Nothing about their authorization
/// depends on it — the sender carries that — so a fixed draw per seed keeps note ids stable.
fn config_note_serial(seed: u64) -> Word {
    Word::from([
        Felt::from(seed as u32),
        Felt::from((seed >> 32) as u32),
        Felt::from(43u32),
        Felt::from(47u32),
    ])
}

/// The stock pause-action note for `action`, sent by `sender` and tagged for `faucet_id`. One
/// script root covers pausing and unpausing; the Domain pauser and unpauser roles gate them
/// separately.
pub fn stock_pause_action_note(
    sender: AccountId,
    faucet_id: AccountId,
    action: PauseConfig,
    seed: u64,
) -> Result<Note> {
    let note = PauseConfigNote::builder()
        .sender(sender)
        .target(faucet_id)
        .config(action)
        .serial_number(config_note_serial(seed))
        .build()
        .map_err(|e| anyhow::anyhow!("building the stock pause action note: {e}"))?;
    Ok(Note::from(note))
}

/// The stock pause-action note that pauses `faucet_id`.
pub fn stock_pause_note(sender: AccountId, faucet_id: AccountId, seed: u64) -> Result<Note> {
    stock_pause_action_note(sender, faucet_id, PauseConfig::Pause, seed)
}

/// The stock pause-action note that unpauses `faucet_id`.
pub fn stock_unpause_note(sender: AccountId, faucet_id: AccountId, seed: u64) -> Result<Note> {
    stock_pause_action_note(sender, faucet_id, PauseConfig::Unpause, seed)
}

/// The stock blocklist-config note that blocks `target` on `faucet_id`.
pub fn stock_block_note(
    sender: AccountId,
    faucet_id: AccountId,
    target: AccountId,
    seed: u64,
) -> Result<Note> {
    stock_block_action_note(
        sender,
        faucet_id,
        BlocklistConfig::BlockAccount { account: target },
        seed,
    )
}

/// The stock blocklist-config note that unblocks `target` on `faucet_id`.
pub fn stock_unblock_note(
    sender: AccountId,
    faucet_id: AccountId,
    target: AccountId,
    seed: u64,
) -> Result<Note> {
    stock_block_action_note(
        sender,
        faucet_id,
        BlocklistConfig::UnblockAccount { account: target },
        seed,
    )
}

/// The stock blocklist-config note for `config`, sent by `sender` and tagged for `faucet_id`.
pub fn stock_block_action_note(
    sender: AccountId,
    faucet_id: AccountId,
    config: BlocklistConfig,
    seed: u64,
) -> Result<Note> {
    let note = BlocklistConfigNote::builder()
        .sender(sender)
        .target(faucet_id)
        .config(config)
        .serial_number(config_note_serial(seed))
        .build()
        .map_err(|e| anyhow::anyhow!("building the stock blocklist config note: {e}"))?;
    Ok(Note::from(note))
}

/// The faucet's min-burn note for `new_min`, built through the factory that refuses a sub-floor
/// value.
pub fn stock_min_burn_note(
    sender: AccountId,
    faucet_id: AccountId,
    new_min: u64,
    seed: u64,
) -> Result<Note> {
    let mut rng = EidosRandomCoin::new(config_note_serial(seed));
    let new_min = AssetAmount::new(new_min)
        .map_err(|e| anyhow::anyhow!("min-burn amount out of range: {e}"))?;
    XReserveMinBurnAmountNote::builder()
        .sender(sender)
        .target(faucet_id)
        .min_burn_amount(new_min)
        .generate_serial_number(&mut rng)
        .build()
        .map_err(|e| anyhow::anyhow!("building the min-burn note: {e}"))
}

/// The stock faucet-metadata config note that sets `faucet_id`'s max supply to `new_max_supply`.
/// One script root covers all four metadata setters; only the max supply is built mutable.
pub fn stock_set_max_supply_note(
    sender: AccountId,
    faucet_id: AccountId,
    new_max_supply: u64,
    seed: u64,
) -> Result<Note> {
    let max_supply = AssetAmount::new(new_max_supply)
        .map_err(|e| anyhow::anyhow!("max supply out of range: {e}"))?;
    let note = FaucetMetadataConfigNote::builder()
        .sender(sender)
        .target(faucet_id)
        .config(FaucetMetadataConfig::SetMaxSupply { max_supply })
        .serial_number(config_note_serial(seed))
        .build()
        .map_err(|e| anyhow::anyhow!("building the stock set-max-supply note: {e}"))?;
    Ok(Note::from(note))
}
