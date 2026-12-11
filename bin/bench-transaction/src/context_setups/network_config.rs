//! Benchmark scenarios where a network account carrying the required management components
//! consumes a standard action note.
//!
//! Each scenario mirrors the account fixture of the corresponding note test suite in
//! `crates/miden-testing/tests/scripts/`, changing only what the canonical network-account
//! transaction requires: the account authenticates with `Auth::NetworkAccount` (allowlisting
//! exactly the consumed note's script root), its vault holds the native fee asset, and the chain
//! charges the network verification base fee so the auth procedure pays a TX_FEE note.
//!
//! Every scenario benchmarks one representative action selector (documented per builder). The
//! other selectors of the same note run the identical dispatch path with different storage
//! accesses, so their costs are expected to stay within the same fee bracket.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use miden_protocol::account::{
    AccountBuilder,
    AccountCode,
    AccountComponent,
    AccountId,
    AccountType,
    RoleSymbol,
    StorageMapKey,
};
use miden_protocol::asset::{AssetAmount, NonFungibleAsset, TokenSymbol};
use miden_protocol::crypto::ecdh::ecgfp5::SecretKey;
use miden_protocol::note::{Note, NoteScriptRoot, NoteTag};
use miden_protocol::testing::account_id::AccountIdBuilder;
use miden_protocol::transaction::RawOutputNote;
use miden_protocol::{Felt, Word};
use miden_standards::account::access::pausable::{Pausable, PausableManager};
use miden_standards::account::access::{AccessControl, Authority, Ownable2Step};
use miden_standards::account::auth::AuthNetworkAccount;
use miden_standards::account::faucets::{
    Description,
    FungibleFaucet,
    NonFungibleFaucet,
    TokenName,
};
use miden_standards::account::fees::ConstantFeeManager;
use miden_standards::account::policies::{
    AllowlistManager,
    BlocklistManager,
    BurnPolicy,
    MintPolicy,
    ReceivePolicy,
    SendPolicy,
    SupplyRestrictionManager,
    SupplyRestrictionPolicy,
    TokenPolicyManager,
    TokenRestrictionManager,
    TokenRestrictionPolicy,
};
use miden_standards::account::upgrade::UpgradeManager;
use miden_standards::account::wallets::BasicWallet;
use miden_standards::note::config::{
    AllowlistConfig,
    AllowlistConfigNote,
    AuthorityConfig,
    AuthorityConfigNote,
    BlocklistConfig,
    BlocklistConfigNote,
    ConstantFeePolicyConfigNote,
    EncryptedAssetsIssuerKeyConfigNote,
    FaucetMetadataConfig,
    FaucetMetadataConfigNote,
    FaucetPolicyConfig,
    FaucetPolicyConfigNote,
    MinBurnAmountConfigNote,
    NetworkAccountConfig,
    NetworkAccountConfigNote,
    OwnerConfig,
    OwnerConfigNote,
    PauseConfig,
    PauseConfigNote,
    RbacConfig,
    RbacConfigNote,
    ReplacementNote,
    SupplyRestrictionConfig,
    SupplyRestrictionConfigNote,
    TokenRestrictionConfig,
    TokenRestrictionConfigNote,
};
use miden_standards::note::{EncryptedAssetsIssuerKey, P2idNoteStorage, UpgradeNote};
use miden_testing::{AccountState, Auth, MockTransaction};
use rand::Rng;

// FAUCET POLICY ACTION NOTE SETUP
// ================================================================================================

/// Returns the transaction context for a network faucet consuming a FAUCET_POLICY_CONFIG note.
///
/// The faucet carries a `TokenPolicyManager` with an `owner_only` mint and burn policy registered
/// as allowed alternatives to the active `allow_all` policies, gated by the owner wallet via
/// `Authority::OwnerControlled` (mirrors `create_faucet_with_policies` in the
/// `faucet_policy_config` test suite). The benchmarked action is `SetMintPolicy`, switching the
/// active mint policy to the allowed `owner_only` alternative.
pub fn tx_consume_faucet_policy_config_note_network() -> Result<MockTransaction> {
    let mut builder = super::chain_builder(true);

    // the owner wallet authorized to send policy actions
    let owner = builder.add_existing_wallet(Auth::IncrNonce)?;

    let faucet = FungibleFaucet::builder()
        .name(TokenName::new("SYM")?)
        .symbol("SYM".try_into()?)
        .decimals(8)
        .max_supply(AssetAmount::new(1_000_000)?)
        .build()?;

    let token_policy_manager = TokenPolicyManager::builder()
        .active_mint_policy(MintPolicy::allow_all())
        .allowed_mint_policy(MintPolicy::owner_only())
        .active_burn_policy(BurnPolicy::allow_all())
        .allowed_burn_policy(BurnPolicy::owner_only())
        .active_send_policy(SendPolicy::allow_all())
        .active_receive_policy(ReceivePolicy::allow_all())
        .build();

    let account_builder = AccountBuilder::new([43; 32])
        .account_type(AccountType::Public)
        .with_component(faucet)
        .with_component(Ownable2Step::new(owner.id()))
        .with_component(Authority::OwnerControlled)
        .with_components(token_policy_manager)
        .with_assets([super::fee_funding_asset()?]);
    let account = builder.add_account_from_builder(
        super::network_auth([FaucetPolicyConfigNote::script_root()])?,
        account_builder,
        AccountState::Exists,
    )?;

    let note: Note = FaucetPolicyConfigNote::builder()
        .sender(owner.id())
        .target(account.id())
        .config(FaucetPolicyConfig::SetMintPolicy {
            policy_root: MintPolicy::owner_only().root(),
        })
        .generate_serial_number(builder.rng_mut())
        .build()?
        .into();
    builder.add_output_note(RawOutputNote::Full(note.clone()));

    let mock_chain = builder.build()?;

    mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(note.id())
        .build()
}

// FUNGIBLE FAUCET CONFIG NOTE SETUP
// ================================================================================================

/// Returns the transaction context for a network faucet consuming a FAUCET_METADATA_CONFIG note.
///
/// The faucet carries the token metadata with every mutability flag set, gated by the owner wallet
/// via `Authority::OwnerControlled` (mirrors `create_faucet` in the `faucet_metadata` test suite).
/// The benchmarked action is `SetDescription`, the most expensive selector: it commits to the
/// 7-Word payload and republishes it in the advice map before the call, which the `SetMaxSupply`
/// selector does not do.
pub fn tx_consume_faucet_metadata_config_note_network() -> Result<MockTransaction> {
    let mut builder = super::chain_builder(true);

    // the owner wallet authorized to send metadata config notes
    let owner = builder.add_existing_wallet(Auth::IncrNonce)?;

    let faucet = FungibleFaucet::builder()
        .name(TokenName::new("SYM")?)
        .symbol("SYM".try_into()?)
        .decimals(8)
        .max_supply(AssetAmount::new(1_000_000)?)
        .is_description_mutable(true)
        .is_logo_uri_mutable(true)
        .is_external_uri_mutable(true)
        .is_max_supply_mutable(true)
        .build()?;

    let account_builder = AccountBuilder::new([43; 32])
        .account_type(AccountType::Public)
        .with_component(faucet)
        .with_component(Ownable2Step::new(owner.id()))
        .with_component(Authority::OwnerControlled)
        .with_component(Pausable::unpaused())
        .with_assets([super::fee_funding_asset()?]);
    let account = builder.add_account_from_builder(
        super::network_auth([FaucetMetadataConfigNote::script_root()])?,
        account_builder,
        AccountState::Exists,
    )?;

    let note: Note = FaucetMetadataConfigNote::builder()
        .sender(owner.id())
        .target(account.id())
        .config(FaucetMetadataConfig::SetDescription {
            description: Description::new("benchmarked token description")?,
        })
        .generate_serial_number(builder.rng_mut())
        .build()?
        .into();
    builder.add_output_note(RawOutputNote::Full(note.clone()));

    let mock_chain = builder.build()?;

    mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(note.id())
        .build()
}

// MIN BURN AMOUNT CONFIG NOTE SETUP
// ================================================================================================

/// Returns the transaction context for a network faucet consuming a MIN_BURN_AMOUNT_CONFIG note.
///
/// The faucet carries a `TokenPolicyManager` whose active burn policy is `min_burn_amount`, gated
/// by the owner wallet via `Authority::OwnerControlled` (mirrors the account fixture of the
/// `min_burn_amount_config` test suite). The benchmarked action raises the configured threshold.
pub fn tx_consume_min_burn_amount_config_note_network() -> Result<MockTransaction> {
    let mut builder = super::chain_builder(true);

    // the owner wallet authorized to send min burn amount config notes
    let owner = builder.add_existing_wallet(Auth::IncrNonce)?;

    let faucet = FungibleFaucet::builder()
        .name(TokenName::new("SYM")?)
        .symbol("SYM".try_into()?)
        .decimals(8)
        .max_supply(AssetAmount::new(1_000_000)?)
        .build()?;

    let token_policy_manager = TokenPolicyManager::builder()
        .active_mint_policy(MintPolicy::allow_all())
        .active_burn_policy(BurnPolicy::min_burn_amount(AssetAmount::new(100)?))
        .active_send_policy(SendPolicy::allow_all())
        .active_receive_policy(ReceivePolicy::allow_all())
        .build();

    let account_builder = AccountBuilder::new([43; 32])
        .account_type(AccountType::Public)
        .with_component(faucet)
        .with_component(Ownable2Step::new(owner.id()))
        .with_component(Authority::OwnerControlled)
        .with_components(token_policy_manager)
        .with_assets([super::fee_funding_asset()?]);
    let account = builder.add_account_from_builder(
        super::network_auth([MinBurnAmountConfigNote::script_root()])?,
        account_builder,
        AccountState::Exists,
    )?;

    let note: Note = MinBurnAmountConfigNote::builder()
        .sender(owner.id())
        .target(account.id())
        .min_burn_amount(AssetAmount::new(500)?)
        .generate_serial_number(builder.rng_mut())
        .build()?
        .into();
    builder.add_output_note(RawOutputNote::Full(note.clone()));

    let mock_chain = builder.build()?;

    mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(note.id())
        .build()
}

// ENCRYPTED ASSETS ISSUER KEY CONFIG NOTE SETUP
// ================================================================================================

/// Returns the transaction context for a network faucet consuming an
/// ENCRYPTED_ASSETS_ISSUER_KEY_CONFIG note.
///
/// The faucet carries a `TokenPolicyManager` whose active send policy is the encrypted assets
/// policy, which installs the issuer key gated by the owner wallet via `Authority::OwnerControlled`
/// (mirrors the owned faucet fixture of the `encrypted_assets_policy` test suite). The benchmarked
/// action rotates the issuer key.
pub fn tx_consume_encrypted_assets_issuer_key_config_note_network() -> Result<MockTransaction> {
    let mut builder = super::chain_builder(true);

    // the owner wallet authorized to send issuer key config notes
    let owner = builder.add_existing_wallet(Auth::IncrNonce)?;

    let faucet = FungibleFaucet::builder()
        .name(TokenName::new("ENC")?)
        .symbol("ENC".try_into()?)
        .decimals(8)
        .max_supply(AssetAmount::new(1_000_000)?)
        .build()?;

    let initial_issuer_key =
        EncryptedAssetsIssuerKey::new(SecretKey::from_bytes(&[7; 40])?.public_key());
    let token_policy_manager = TokenPolicyManager::builder()
        .active_mint_policy(MintPolicy::allow_all())
        .active_burn_policy(BurnPolicy::allow_all())
        .active_send_policy(SendPolicy::with_encrypted_assets(initial_issuer_key))
        .active_receive_policy(ReceivePolicy::allow_all())
        .build();

    let account_builder = AccountBuilder::new([43; 32])
        .account_type(AccountType::Public)
        .with_component(faucet)
        .with_component(Ownable2Step::new(owner.id()))
        .with_component(Authority::OwnerControlled)
        .with_components(token_policy_manager)
        .with_assets([super::fee_funding_asset()?]);
    let account = builder.add_account_from_builder(
        super::network_auth([EncryptedAssetsIssuerKeyConfigNote::script_root()])?,
        account_builder,
        AccountState::Exists,
    )?;

    let new_issuer_key =
        EncryptedAssetsIssuerKey::new(SecretKey::from_bytes(&[8; 40])?.public_key());
    let note: Note = EncryptedAssetsIssuerKeyConfigNote::builder()
        .sender(owner.id())
        .target(account.id())
        .issuer_key(new_issuer_key)
        .generate_serial_number(builder.rng_mut())
        .build()?
        .into();
    builder.add_output_note(RawOutputNote::Full(note.clone()));

    let mock_chain = builder.build()?;

    mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(note.id())
        .build()
}

// LIST CONFIG NOTE SETUP
// ================================================================================================

/// Returns the transaction context for a network faucet consuming an ALLOWLIST_CONFIG note.
///
/// The benchmarked action is `AllowAccount`, adding an account to the initially empty allowlist.
/// See [`tx_consume_list_config_note_network`] for the account fixture.
pub fn tx_consume_allowlist_config_note_network() -> Result<MockTransaction> {
    tx_consume_list_config_note_network(ListKind::Allowlist)
}

/// Returns the transaction context for a network faucet consuming a BLOCKLIST_CONFIG note.
///
/// The benchmarked action is `BlockAccount`, adding an account to the initially empty blocklist.
/// See [`tx_consume_list_config_note_network`] for the account fixture.
pub fn tx_consume_blocklist_config_note_network() -> Result<MockTransaction> {
    tx_consume_list_config_note_network(ListKind::Blocklist)
}

/// The two transfer-list kinds. The pieces differing between the ALLOWLIST_CONFIG and
/// BLOCKLIST_CONFIG scenarios (transfer policy, list manager component, and consumed note) are
/// all derived from this discriminant via the methods below, keeping the per-list choices in one
/// place.
#[derive(Clone, Copy)]
enum ListKind {
    Allowlist,
    Blocklist,
}

impl ListKind {
    /// The list's empty basic send policy.
    fn send_policy(self) -> SendPolicy {
        match self {
            ListKind::Allowlist => SendPolicy::empty_basic_allowlist(),
            ListKind::Blocklist => SendPolicy::empty_basic_blocklist(),
        }
    }

    /// The list's empty basic receive policy.
    fn receive_policy(self) -> ReceivePolicy {
        match self {
            ListKind::Allowlist => ReceivePolicy::empty_basic_allowlist(),
            ListKind::Blocklist => ReceivePolicy::empty_basic_blocklist(),
        }
    }

    /// The list's manager admin component.
    fn manager(self) -> AccountComponent {
        match self {
            ListKind::Allowlist => AllowlistManager.into(),
            ListKind::Blocklist => BlocklistManager.into(),
        }
    }

    /// The list's config note script root.
    fn script_root(self) -> NoteScriptRoot {
        match self {
            ListKind::Allowlist => AllowlistConfigNote::script_root(),
            ListKind::Blocklist => BlocklistConfigNote::script_root(),
        }
    }

    /// The list's config note carrying the benchmarked action: adding `listed` to the initially
    /// empty list.
    fn build_note(
        self,
        sender: AccountId,
        target: AccountId,
        listed: AccountId,
        rng: &mut impl Rng,
    ) -> Result<Note> {
        let note = match self {
            ListKind::Allowlist => AllowlistConfigNote::builder()
                .sender(sender)
                .target(target)
                .config(AllowlistConfig::AllowAccount { account: listed })
                .generate_serial_number(rng)
                .build()?
                .into(),
            ListKind::Blocklist => BlocklistConfigNote::builder()
                .sender(sender)
                .target(target)
                .config(BlocklistConfig::BlockAccount { account: listed })
                .generate_serial_number(rng)
                .build()?
                .into(),
        };
        Ok(note)
    }
}

/// Returns the transaction context for a network faucet consuming a transfer-list config note.
///
/// Shared setup of the ALLOWLIST_CONFIG and BLOCKLIST_CONFIG scenarios: the faucet carries the
/// list's basic transfer policy on send and receive plus the list's manager admin component,
/// gated by the owner wallet via `Authority::OwnerControlled` (mirrors the
/// `add_faucet_with_owner_{allowlist,blocklist}_transfer` fixtures in the respective test
/// suites). The benchmarked action adds an account to the initially empty list.
fn tx_consume_list_config_note_network(list: ListKind) -> Result<MockTransaction> {
    let mut builder = super::chain_builder(true);

    // the owner wallet authorized to send list config notes
    let owner = builder.add_existing_wallet(Auth::IncrNonce)?;

    let faucet = FungibleFaucet::builder()
        .name(TokenName::new("SYM")?)
        .symbol("SYM".try_into()?)
        .decimals(8)
        .max_supply(AssetAmount::new(1_000_000)?)
        .build()?;

    let token_policy_manager = TokenPolicyManager::builder()
        .active_mint_policy(MintPolicy::allow_all())
        .active_burn_policy(BurnPolicy::allow_all())
        .active_send_policy(list.send_policy())
        .active_receive_policy(list.receive_policy())
        .build();

    let account_builder = AccountBuilder::new([43; 32])
        .account_type(AccountType::Public)
        .with_component(faucet)
        .with_component(Ownable2Step::new(owner.id()))
        .with_component(Authority::OwnerControlled)
        .with_components(token_policy_manager)
        .with_component(list.manager())
        .with_assets([super::fee_funding_asset()?]);
    let account = builder.add_account_from_builder(
        super::network_auth([list.script_root()])?,
        account_builder,
        AccountState::Exists,
    )?;

    // the account added to the initially empty list by the benchmarked action
    let listed = AccountIdBuilder::new().build_with_seed([3; 32]);
    let note = list.build_note(owner.id(), account.id(), listed, builder.rng_mut())?;
    builder.add_output_note(RawOutputNote::Full(note.clone()));

    let mock_chain = builder.build()?;

    mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(note.id())
        .build()
}

// SUPPLY RESTRICTION CONFIG NOTE SETUP
// ================================================================================================

/// Returns the transaction context for a network faucet consuming a SUPPLY_RESTRICTION_CONFIG
/// note.
///
/// The faucet carries the `SupplyRestrictionPolicy` component, which installs the restricted
/// amounts map, and the `SupplyRestrictionManager` component gated by the owner wallet via
/// `Authority::OwnerControlled` (mirrors the account fixture of the `supply_restriction` test
/// suite). The benchmarked action is `Confiscate`, the most expensive selector: on top of the
/// restricted amounts map write that `Freeze` and `Unfreeze` also do, it decreases the token
/// supply.
pub fn tx_consume_supply_restriction_config_note_network() -> Result<MockTransaction> {
    let mut builder = super::chain_builder(true);

    // the owner wallet authorized to send supply restriction config notes
    let owner = builder.add_existing_wallet(Auth::IncrNonce)?;

    let faucet = FungibleFaucet::builder()
        .name(TokenName::new("SYM")?)
        .symbol("SYM".try_into()?)
        .decimals(8)
        .max_supply(AssetAmount::new(1_000_000)?)
        .token_supply(AssetAmount::new(1_000)?)
        .build()?;

    let account_builder = AccountBuilder::new([43; 32])
        .account_type(AccountType::Public)
        .with_component(faucet)
        .with_component(Ownable2Step::new(owner.id()))
        .with_component(Authority::OwnerControlled)
        .with_component(SupplyRestrictionPolicy::default())
        .with_component(SupplyRestrictionManager)
        .with_assets([super::fee_funding_asset()?]);
    let account = builder.add_account_from_builder(
        super::network_auth([SupplyRestrictionConfigNote::script_root()])?,
        account_builder,
        AccountState::Exists,
    )?;

    // the holder account whose balance is confiscated by the benchmarked action
    let holder = AccountIdBuilder::new().build_with_seed([3; 32]);
    let note: Note = SupplyRestrictionConfigNote::builder()
        .sender(owner.id())
        .target(account.id())
        .config(SupplyRestrictionConfig::Confiscate {
            account: holder,
            amount: AssetAmount::new(100)?,
        })
        .generate_serial_number(builder.rng_mut())
        .build()?
        .into();
    builder.add_output_note(RawOutputNote::Full(note.clone()));

    let mock_chain = builder.build()?;

    mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(note.id())
        .build()
}

// TOKEN RESTRICTION CONFIG NOTE SETUP
// ================================================================================================

/// Returns the transaction context for a network non-fungible faucet consuming a
/// TOKEN_RESTRICTION_CONFIG note.
///
/// The faucet carries the `TokenRestrictionPolicy` component, which installs the restrictions map,
/// and the `TokenRestrictionManager` component gated by the owner wallet via
/// `Authority::OwnerControlled` (mirrors the account fixture of the `token_restriction` test
/// suite), and has issued the restricted token. The benchmarked action is `Confiscate` with a
/// public replacement note, the most expensive selector: on top of the asset-status registry read
/// and the restrictions map write that `Freeze` also does, it derives the replacement token,
/// issues it and creates the replacement note, whose recipient it computes.
pub fn tx_consume_token_restriction_config_note_network() -> Result<MockTransaction> {
    let mut builder = super::chain_builder(true);

    // the owner wallet authorized to send token restriction config notes
    let owner = builder.add_existing_wallet(Auth::IncrNonce)?;

    let faucet = NonFungibleFaucet::builder()
        .name(TokenName::new("NFT")?)
        .symbol(TokenSymbol::new("NFT")?)
        .build()?;

    let account_builder = AccountBuilder::new([43; 32])
        .account_type(AccountType::Public)
        .with_component(faucet)
        .with_component(Ownable2Step::new(owner.id()))
        .with_component(Authority::OwnerControlled)
        .with_component(TokenRestrictionPolicy)
        .with_component(TokenRestrictionManager)
        .with_assets([super::fee_funding_asset()?]);
    let mut account = builder.add_account_from_builder(
        super::network_auth([TokenRestrictionConfigNote::script_root()])?,
        account_builder,
        AccountState::Exists,
    )?;

    // the token confiscated by the benchmarked action, written to the faucet's asset-status
    // registry as issued (status 1)
    let token_value = Word::from([1u32, 2, 3, 4]);
    let token = NonFungibleAsset::from_parts(account.id(), token_value);
    account.storage_mut().set_map_item(
        NonFungibleFaucet::asset_status_slot(),
        StorageMapKey::new(Word::new([token_value[0], token_value[1], Felt::ZERO, Felt::ZERO])),
        Word::from([1u32, 0, 0, 0]),
    )?;
    builder.add_account(account.clone())?;

    let note: Note = TokenRestrictionConfigNote::builder()
        .sender(owner.id())
        .target(account.id())
        .config(TokenRestrictionConfig::Confiscate {
            token_id: token.id().asset_class(),
            salt: Word::from([6u32; 4]),
            replacement_note: ReplacementNote::Public {
                recipient: P2idNoteStorage::new(owner.id()).into_recipient(Word::from([5u32; 4])),
                tag: NoteTag::with_account_target(owner.id()),
            },
        })
        .generate_serial_number(builder.rng_mut())
        .build()?
        .into();
    builder.add_output_note(RawOutputNote::Full(note.clone()));

    let mock_chain = builder.build()?;

    mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(note.id())
        .build()
}

// PAUSE ACTION NOTE SETUP
// ================================================================================================

/// Returns the transaction context for a network pausable account consuming a PAUSE_CONFIG note.
///
/// The account carries `PausableManager` gated by the owner wallet via `Authority::OwnerControlled`
/// (installed by `AccessControl::Ownable2Step`), plus the `Pausable` storage component (mirrors
/// `create_pausable_account` in the `pause_config` test suite). The benchmarked action is `Pause`
/// on the initially unpaused account.
pub fn tx_consume_pause_config_note_network() -> Result<MockTransaction> {
    let mut builder = super::chain_builder(true);

    // the owner wallet authorized to send pause actions
    let owner = builder.add_existing_wallet(Auth::IncrNonce)?;

    let account_builder = AccountBuilder::new([43; 32])
        .account_type(AccountType::Public)
        .with_components(AccessControl::Ownable2Step { owner: owner.id() })
        .with_component(Pausable::unpaused())
        .with_component(PausableManager)
        .with_assets([super::fee_funding_asset()?]);
    let account = builder.add_account_from_builder(
        super::network_auth([PauseConfigNote::script_root()])?,
        account_builder,
        AccountState::Exists,
    )?;

    let note: Note = PauseConfigNote::builder()
        .sender(owner.id())
        .target(account.id())
        .config(PauseConfig::Pause)
        .generate_serial_number(builder.rng_mut())
        .build()?
        .into();
    builder.add_output_note(RawOutputNote::Full(note.clone()));

    let mock_chain = builder.build()?;

    mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(note.id())
        .build()
}

// OWNER ACTION NOTE SETUP
// ================================================================================================

/// Returns the transaction context for a network ownable account consuming an OWNER_CONFIG note.
///
/// The account carries the `Ownable2Step` component owned by the owner wallet (mirrors
/// `create_ownable_account` in the `ownable2step` test suite). The benchmarked action is
/// `TransferOwnership`, nominating a new owner.
pub fn tx_consume_owner_config_note_network() -> Result<MockTransaction> {
    let mut builder = super::chain_builder(true);

    // the owner wallet authorized to send owner actions
    let owner = builder.add_existing_wallet(Auth::IncrNonce)?;
    let new_owner = AccountIdBuilder::new().build_with_seed([2; 32]);

    let account_builder = AccountBuilder::new([1; 32])
        .account_type(AccountType::Public)
        .with_component(Ownable2Step::new(owner.id()))
        .with_assets([super::fee_funding_asset()?]);
    let account = builder.add_account_from_builder(
        super::network_auth([OwnerConfigNote::script_root()])?,
        account_builder,
        AccountState::Exists,
    )?;

    let note: Note = OwnerConfigNote::builder()
        .sender(owner.id())
        .target(account.id())
        .config(OwnerConfig::TransferOwnership { new_owner: Some(new_owner) })
        .generate_serial_number(builder.rng_mut())
        .build()?
        .into();
    builder.add_output_note(RawOutputNote::Full(note.clone()));

    let mock_chain = builder.build()?;

    mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(note.id())
        .build()
}

// RBAC ACTION NOTE SETUP
// ================================================================================================

/// Returns the transaction context for a network RBAC account consuming an RBAC_CONFIG note.
///
/// The account carries `AccessControl::Rbac` with the admin wallet seeded as the initial `ADMIN`
/// role member (mirrors `create_rbac_account_with_admin` in the `rbac` test suite). The
/// benchmarked action is `GrantRole`, granting the `MINTER` role to a member account.
pub fn tx_consume_rbac_config_note_network() -> Result<MockTransaction> {
    let mut builder = super::chain_builder(true);

    // the admin wallet authorized to send role administration actions
    let admin = builder.add_existing_wallet(Auth::IncrNonce)?;
    let member = AccountIdBuilder::new().build_with_seed([42; 32]);

    let account_builder = AccountBuilder::new([9; 32])
        .account_type(AccountType::Public)
        .with_components(AccessControl::Rbac {
            admin: admin.id(),
            procedure_roles: BTreeMap::new(),
        })
        .with_assets([super::fee_funding_asset()?]);
    let account = builder.add_account_from_builder(
        super::network_auth([RbacConfigNote::script_root()])?,
        account_builder,
        AccountState::Exists,
    )?;

    let note: Note = RbacConfigNote::builder()
        .sender(admin.id())
        .target(account.id())
        .config(RbacConfig::GrantRole {
            role: RoleSymbol::new("MINTER")?,
            account: member,
        })
        .generate_serial_number(builder.rng_mut())
        .build()?
        .into();
    builder.add_output_note(RawOutputNote::Full(note.clone()));

    let mock_chain = builder.build()?;

    mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(note.id())
        .build()
}

// AUTHORITY ACTION NOTE SETUP
// ================================================================================================

/// Returns the transaction context for a network owner-controlled account consuming an
/// AUTHORITY_CONFIG note.
///
/// The account carries the `Authority` component gated by the owner wallet via
/// `Authority::OwnerControlled` (installed by `AccessControl::Ownable2Step`), mirroring
/// `create_owner_controlled_account` in the `authority` config note test suite. The benchmarked
/// action is `Freeze` on the initially unfrozen account.
pub fn tx_consume_authority_config_note_network() -> Result<MockTransaction> {
    let mut builder = super::chain_builder(true);

    // the owner wallet authorized to operate the emergency switch
    let owner = builder.add_existing_wallet(Auth::IncrNonce)?;

    let account_builder = AccountBuilder::new([44; 32])
        .account_type(AccountType::Public)
        .with_components(AccessControl::Ownable2Step { owner: owner.id() })
        .with_assets([super::fee_funding_asset()?]);
    let account = builder.add_account_from_builder(
        super::network_auth([AuthorityConfigNote::script_root()])?,
        account_builder,
        AccountState::Exists,
    )?;

    let note: Note = AuthorityConfigNote::builder()
        .sender(owner.id())
        .target(account.id())
        .config(AuthorityConfig::Freeze)
        .generate_serial_number(builder.rng_mut())
        .build()?
        .into();
    builder.add_output_note(RawOutputNote::Full(note.clone()));

    let mock_chain = builder.build()?;

    mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(note.id())
        .build()
}

// NETWORK ACCOUNT CONFIG NOTE SETUP
// ================================================================================================

/// Returns the transaction context in which a network account consumes a NETWORK_ACCOUNT_CONFIG
/// note.
///
/// The account opts into allowlist management: `AuthNetworkAccount` (which auto-allowlists the
/// config-note root) gated by the Ownable2Step owner via `Authority::OwnerControlled` (mirrors
/// `build_owner_controlled_account` in the `network_account` auth test suite). The benchmarked
/// action is `AddAllowedNoteScript`; the other selectors run the identical dispatch path.
pub fn tx_consume_network_account_config_note_network() -> Result<MockTransaction> {
    let mut builder = super::chain_builder(true);

    // the owner authorized to send config notes; only its ID is needed
    let owner = AccountId::builder().account_type(AccountType::Private).build_with_seed([9; 32]);

    let auth_components =
        AuthNetworkAccount::new(BTreeSet::new(), super::fee_policy_manager([], &[])?)?;
    let account = AccountBuilder::new([7; 32])
        .account_type(AccountType::Public)
        .with_components(auth_components)
        .with_components(AccessControl::Ownable2Step { owner })
        .with_assets([super::fee_funding_asset()?])
        .build_existing()?;
    builder.add_account(account.clone())?;

    let note: Note = NetworkAccountConfigNote::builder()
        .sender(owner)
        .target(account.id())
        .config(NetworkAccountConfig::AddAllowedNoteScript {
            script_root: NoteScriptRoot::from_array([1, 2, 3, 4]),
        })
        .serial_number(Word::from([1u32, 0, 0, 0]))
        .build()?
        .into();
    builder.add_output_note(RawOutputNote::Full(note.clone()));

    let mock_chain = builder.build()?;

    mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(note.id())
        .build()
}

// UPGRADE NOTE SETUP
// ================================================================================================

/// Returns the transaction context in which a network account consumes an UPGRADE note.
///
/// The account carries `UpgradeManager` gated by the Ownable2Step owner via
/// `Authority::OwnerControlled`. The note upgrades the account to its current code extended with
/// `BasicWallet`.
pub fn tx_consume_upgrade_note_network() -> Result<MockTransaction> {
    let mut builder = super::chain_builder(true);

    // the owner authorized to send upgrade notes; only its ID is needed
    let owner = AccountId::builder().account_type(AccountType::Private).build_with_seed([9; 32]);

    let upgrade_note_root = UpgradeNote::script_root();
    let components: Vec<AccountComponent> = AuthNetworkAccount::new(
        BTreeSet::from([upgrade_note_root]),
        super::fee_policy_manager([upgrade_note_root], &[])?,
    )?
    .into_iter()
    .chain(AccessControl::Ownable2Step { owner })
    .chain([UpgradeManager.into()])
    .collect();
    let upgraded_code = AccountCode::from_components(
        &components.iter().cloned().chain([BasicWallet.into()]).collect::<Vec<_>>(),
    )?;

    let account = AccountBuilder::new([7; 32])
        .account_type(AccountType::Public)
        .with_components(components)
        .with_assets([super::fee_funding_asset()?])
        .build_existing()?;
    builder.add_account(account.clone())?;

    let note: Note = UpgradeNote::builder()
        .sender(owner)
        .target(account.id())
        .code(upgraded_code)
        .serial_number(Word::from([1u32, 0, 0, 0]))
        .build()?
        .into();
    builder.add_output_note(RawOutputNote::Full(note.clone()));

    let mock_chain = builder.build()?;

    mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(note.id())
        .build()
}

// CONSTANT FEE POLICY CONFIG NOTE SETUP
// ================================================================================================

/// Returns the transaction context in which a network account consumes a
/// CONSTANT_FEE_POLICY_CONFIG note.
///
/// The account carries `ConstantFeeManager` (managing a `BasicConstantFeePolicy`'s fee
/// schedule) gated by the Ownable2Step owner via `Authority::OwnerControlled`, mirroring
/// `build_manageable_fee_account` in the `constant_fee_manager` test suite. The consumed
/// note's own script root is allowlisted and 0-fee-scheduled via `network_auth`; the note schedules
/// a non-zero fee for an unrelated target root.
pub fn tx_consume_constant_fee_policy_config_note_network() -> Result<MockTransaction> {
    let mut builder = super::chain_builder(true);

    // the owner authorized to send config notes; only its ID is needed
    let owner = AccountId::builder().account_type(AccountType::Private).build_with_seed([9; 32]);

    let account_builder = AccountBuilder::new([7; 32])
        .account_type(AccountType::Public)
        .with_component(Ownable2Step::new(owner))
        .with_component(Authority::OwnerControlled)
        .with_component(ConstantFeeManager::for_basic_constant_fee_policy())
        .with_assets([super::fee_funding_asset()?]);
    let account = builder.add_account_from_builder(
        super::network_auth([ConstantFeePolicyConfigNote::script_root()])?,
        account_builder,
        AccountState::Exists,
    )?;

    let note: Note = ConstantFeePolicyConfigNote::builder()
        .sender(owner)
        .target(account.id())
        .note_script_root(NoteScriptRoot::from_array([1, 2, 3, 4]))
        .fee_asset(super::native_fee_asset(100)?)
        .serial_number(Word::from([1u32, 0, 0, 0]))
        .build()?
        .into();
    builder.add_output_note(RawOutputNote::Full(note.clone()));

    let mock_chain = builder.build()?;

    mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(note.id())
        .build()
}
