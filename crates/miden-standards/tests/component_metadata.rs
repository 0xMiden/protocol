//! Tests for the account component metadata embedded in the standard component packages.

use std::collections::BTreeSet;

use miden_protocol::account::component::AccountComponentMetadata;
use miden_protocol::utils::serde::Deserializable;
use miden_protocol::vm::Package;
use miden_standards::account::access::{
    Authority,
    Ownable2Step,
    Pausable,
    PausableManager,
    RoleBasedAccessControl,
};
use miden_standards::account::auth::{
    AuthGuardedMultisig,
    AuthHotColdGuardian,
    AuthMultisig,
    AuthMultisigSmart,
    AuthNetworkAccount,
    AuthSingleSig,
    AuthTxFeeCollector,
    NoAuth,
};
use miden_standards::account::faucets::{FungibleFaucet, NonFungibleFaucet};
use miden_standards::account::fees::{BasicConstantFeePolicy, ConstantFeeManager};
use miden_standards::account::inspection::{AccountSchemaCommitment, CodeInspection};
use miden_standards::account::note_creator::NoteCreator;
use miden_standards::account::oracle::PriceOracle;
use miden_standards::account::policies::{
    AllowlistManager,
    BasicAllowlist,
    BasicBlocklist,
    BlocklistManager,
    BurnAllowAll,
    BurnOwnerOnly,
    BurnPolicy,
    EncryptedAssetsSendPolicy,
    MinBurnAmount,
    MintAllowAll,
    MintNoteScriptOnly,
    MintOwnerOnly,
    MintPolicy,
    SupplyRestrictionManager,
    SupplyRestrictionPolicy,
    TokenPolicyManager,
    TokenRestrictionManager,
    TokenRestrictionPolicy,
    TransferAllowAll,
};
use miden_standards::account::upgrade::UpgradeManager;
use miden_standards::account::wallets::BasicWallet;
use miden_standards::note::EncryptedAssetsIssuerKey;

/// Returns each standard component's `NAME` paired with the metadata read from its package.
fn components() -> Vec<(&'static str, AccountComponentMetadata)> {
    vec![
        (Authority::NAME, Authority::AuthControlled.component_metadata()),
        (Ownable2Step::NAME, Ownable2Step::component_metadata()),
        (Pausable::NAME, Pausable::component_metadata()),
        (PausableManager::NAME, PausableManager::component_metadata()),
        (RoleBasedAccessControl::NAME, RoleBasedAccessControl::component_metadata()),
        (AuthGuardedMultisig::NAME, AuthGuardedMultisig::component_metadata()),
        (AuthHotColdGuardian::NAME, AuthHotColdGuardian::component_metadata()),
        (AuthMultisig::NAME, AuthMultisig::component_metadata()),
        (AuthMultisigSmart::NAME, AuthMultisigSmart::component_metadata()),
        (AuthNetworkAccount::NAME, AuthNetworkAccount::component_metadata()),
        (NoAuth::NAME, NoAuth::component_metadata()),
        (AuthSingleSig::NAME, AuthSingleSig::component_metadata()),
        (AuthTxFeeCollector::NAME, AuthTxFeeCollector::component_metadata()),
        (FungibleFaucet::NAME, FungibleFaucet::component_metadata()),
        (NonFungibleFaucet::NAME, NonFungibleFaucet::component_metadata()),
        (BurnAllowAll::NAME, BurnAllowAll::component_metadata()),
        (MinBurnAmount::NAME, MinBurnAmount::component_metadata()),
        (BurnOwnerOnly::NAME, BurnOwnerOnly::component_metadata()),
        (MintAllowAll::NAME, MintAllowAll::component_metadata()),
        (MintNoteScriptOnly::NAME, MintNoteScriptOnly::component_metadata()),
        (MintOwnerOnly::NAME, MintOwnerOnly::component_metadata()),
        (
            TokenPolicyManager::NAME,
            TokenPolicyManager::builder()
                .active_mint_policy(MintPolicy::allow_all())
                .active_burn_policy(BurnPolicy::allow_all())
                .build()
                .component_metadata(),
        ),
        (TransferAllowAll::NAME, TransferAllowAll::component_metadata()),
        (AllowlistManager::NAME, AllowlistManager::component_metadata()),
        (BasicAllowlist::NAME, BasicAllowlist::component_metadata()),
        (BasicBlocklist::NAME, BasicBlocklist::component_metadata()),
        (BlocklistManager::NAME, BlocklistManager::component_metadata()),
        (EncryptedAssetsSendPolicy::NAME, EncryptedAssetsSendPolicy::component_metadata()),
        (EncryptedAssetsIssuerKey::NAME, EncryptedAssetsIssuerKey::component_metadata()),
        (SupplyRestrictionManager::NAME, SupplyRestrictionManager::component_metadata()),
        (SupplyRestrictionPolicy::NAME, SupplyRestrictionPolicy::component_metadata()),
        (TokenRestrictionManager::NAME, TokenRestrictionManager::component_metadata()),
        (TokenRestrictionPolicy::NAME, TokenRestrictionPolicy::component_metadata()),
        (BasicConstantFeePolicy::NAME, BasicConstantFeePolicy::component_metadata()),
        (ConstantFeeManager::NAME, ConstantFeeManager::component_metadata()),
        (CodeInspection::NAME, CodeInspection::component_metadata()),
        (AccountSchemaCommitment::NAME, AccountSchemaCommitment::component_metadata()),
        (NoteCreator::NAME, NoteCreator::component_metadata()),
        (PriceOracle::NAME, PriceOracle::component_metadata()),
        (UpgradeManager::NAME, UpgradeManager::component_metadata()),
        (BasicWallet::NAME, BasicWallet::component_metadata()),
    ]
}

/// The name declared in a component's manifest must match its `NAME` constant.
#[test]
fn manifest_name_matches_component_name() {
    for (name, metadata) in components() {
        assert_eq!(metadata.name(), name);
    }
}

/// Every component must declare a non-empty description.
#[test]
fn every_component_is_described() {
    for (name, metadata) in components() {
        assert!(!metadata.description().is_empty(), "{name} declares no description");
    }
}

/// Every component package produced by the build script must be listed in [`components`], so the
/// tests above cover newly added components.
#[test]
fn every_component_package_is_listed() {
    let listed: BTreeSet<&str> = components().into_iter().map(|(name, _)| name).collect();

    let packages_dir = concat!(env!("OUT_DIR"), "/assets/components");
    for entry in std::fs::read_dir(packages_dir).expect("component packages directory exists") {
        let path = entry.expect("directory entry is readable").path();
        let bytes = std::fs::read(&path).expect("component package is readable");
        let package = Package::read_from_bytes(&bytes).expect("component package deserializes");
        let metadata = AccountComponentMetadata::try_from(&package)
            .expect("component package declares account component metadata");

        assert!(
            listed.contains(metadata.name()),
            "{} ({}) is missing from `components()`",
            metadata.name(),
            path.display()
        );
    }
}
