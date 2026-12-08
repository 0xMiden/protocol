//! Size report of the code registry at mainnet genesis.

use std::collections::BTreeSet;
use std::fs::write;
use std::path::Path;
use std::sync::Arc;

use anyhow::Context;
use miden_agglayer::{AggLayerBridge, agglayer_package};
use miden_protocol::account::AccountComponentCode;
use miden_protocol::transaction::TransactionKernel;
use miden_protocol::utils::serde::Serializable;
use miden_protocol::{CoreLibrary, MastForest, ProtocolLib};
use miden_standards::StandardsLib;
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
    EncryptedAssetsSendPolicy,
    MinBurnAmount,
    MintAllowAll,
    MintNoteScriptOnly,
    MintOwnerOnly,
    SupplyRestrictionManager,
    SupplyRestrictionPolicy,
    TokenPolicyManager,
    TransferAllowAll,
};
use miden_standards::account::upgrade::UpgradeManager;
use miden_standards::account::wallets::BasicWallet;
use miden_standards::note::EncryptedAssetsIssuerKey;
use miden_usdcx::account::XReserveFaucetExtension;
use miden_usdcx::account::xreserve::XReserveStablecoinBuilder;
use miden_usdcx::note::xreserve_admin::XReserveSetAttesterNote;
use serde::{Deserialize, Serialize};

// CODE REGISTRY SIZE
// ================================================================================================

/// The size of the genesis code registry and of the code groups it is merged from.
#[derive(Debug, Serialize)]
struct CodeRegistrySize {
    genesis_registry: ForestSize,
    groups: Vec<GroupSize>,
}

/// The size of a code group that the genesis code registry is merged from.
#[derive(Debug, Serialize)]
struct GroupSize {
    name: &'static str,
    #[serde(flatten)]
    size: ForestSize,
}

/// The size of a [`MastForest`].
#[derive(Debug, Serialize, Deserialize)]
struct ForestSize {
    /// The number of distinct local procedure roots, i.e. the code tree entries the forest adds.
    procedures: usize,
    /// The number of MAST nodes.
    nodes: u32,
    /// The size of the trusted serialization, which stores the digest of every node.
    serialized_bytes: usize,
    /// The size of the hashless serialization, which omits the digests of internal nodes.
    hashless_bytes: usize,
}

impl ForestSize {
    fn new(forest: &MastForest) -> Self {
        let procedures: BTreeSet<_> = forest.local_procedure_digests().collect();

        Self {
            procedures: procedures.len(),
            nodes: forest.num_nodes(),
            serialized_bytes: forest.get_size_hint(),
            hashless_bytes: forest.hashless_size_hint(),
        }
    }
}

/// Measures the genesis code registry and writes the report to `path`.
///
/// The code groups are measured individually as well, so a change to the report can be attributed
/// to the group that caused it.
pub fn write_code_registry_size(path: &Path) -> anyhow::Result<()> {
    let mut serialized = serde_json::to_string_pretty(&code_registry_size()?)
        .context("failed to serialize the size report")?;
    serialized.push('\n');
    write(path, serialized).context("failed to write the size report")?;

    Ok(())
}

/// Measures the genesis code registry and the code groups it is merged from.
fn code_registry_size() -> anyhow::Result<CodeRegistrySize> {
    let groups = genesis_code();
    let genesis_registry = merge(groups.iter().flat_map(|(_, forests)| forests))?;

    Ok(CodeRegistrySize {
        genesis_registry: ForestSize::new(&genesis_registry),
        groups: groups
            .iter()
            .map(|(name, forests)| {
                Ok(GroupSize {
                    name,
                    size: ForestSize::new(&merge(forests)?),
                })
            })
            .collect::<anyhow::Result<_>>()?,
    })
}

/// Merges `forests` into a single [`MastForest`], the way the code registry stores them.
fn merge<'a>(forests: impl IntoIterator<Item = &'a Arc<MastForest>>) -> anyhow::Result<MastForest> {
    let (merged, _) = MastForest::merge(forests.into_iter().map(Arc::as_ref))
        .context("failed to merge the genesis code")?;

    Ok(merged)
}

/// Returns the code that mainnet genesis is expected to register, grouped for the per-group
/// breakdown.
///
/// This is a superset of the [`MockChain`](miden_testing::MockChain) genesis code registry, which
/// only registers the libraries. Mainnet genesis also registers the standard account components,
/// whose auth procedures are not part of the standards library, and the AggLayer and xUSDC code,
/// whose accounts are deployed at or right after genesis.
fn genesis_code() -> [(&'static str, Vec<Arc<MastForest>>); 7] {
    [
        ("transaction kernel", vec![TransactionKernel::package().mast_forest().clone()]),
        ("core", vec![CoreLibrary::default().package().mast_forest().clone()]),
        ("protocol", vec![ProtocolLib::default().package().mast_forest().clone()]),
        ("standards", vec![StandardsLib::default().package().mast_forest().clone()]),
        ("standard components", standard_components()),
        (
            "agglayer",
            vec![
                agglayer_package().mast_forest().clone(),
                component_forest(AggLayerBridge::code()),
            ],
        ),
        (
            "xusdc",
            vec![
                component_forest(XReserveFaucetExtension::code()),
                component_forest(
                    XReserveStablecoinBuilder::burn_policy_component().component_code(),
                ),
                XReserveSetAttesterNote::script().mast(),
            ],
        ),
    ]
}

/// Returns the code of every account component in the standards crate.
fn standard_components() -> Vec<Arc<MastForest>> {
    [
        // access
        Authority::code(),
        Ownable2Step::code(),
        Pausable::code(),
        PausableManager::code(),
        RoleBasedAccessControl::code(),
        // auth
        AuthGuardedMultisig::code(),
        AuthHotColdGuardian::code(),
        AuthMultisig::code(),
        AuthMultisigSmart::code(),
        AuthNetworkAccount::code(),
        AuthSingleSig::code(),
        AuthTxFeeCollector::code(),
        NoAuth::code(),
        // faucets
        FungibleFaucet::code(),
        NonFungibleFaucet::code(),
        // fees
        BasicConstantFeePolicy::code(),
        ConstantFeeManager::code(),
        // inspection
        AccountSchemaCommitment::code(),
        CodeInspection::code(),
        // policies
        BurnAllowAll::code(),
        BurnOwnerOnly::code(),
        MinBurnAmount::code(),
        MintAllowAll::code(),
        MintNoteScriptOnly::code(),
        MintOwnerOnly::code(),
        TokenPolicyManager::code(),
        AllowlistManager::code(),
        BasicAllowlist::code(),
        BasicBlocklist::code(),
        BlocklistManager::code(),
        EncryptedAssetsSendPolicy::code(),
        SupplyRestrictionManager::code(),
        SupplyRestrictionPolicy::code(),
        TransferAllowAll::code(),
        // other
        EncryptedAssetsIssuerKey::code(),
        NoteCreator::code(),
        PriceOracle::code(),
        UpgradeManager::code(),
        BasicWallet::code(),
    ]
    .into_iter()
    .map(component_forest)
    .collect()
}

/// Returns the [`MastForest`] of an account component.
fn component_forest(code: &AccountComponentCode) -> Arc<MastForest> {
    code.as_package().mast_forest().clone()
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use miden_testing::MockChain;

    use super::*;

    /// Relative drift (in percent) tolerated between the measured genesis code registry and the
    /// checked-in report before the freshness check fails.
    ///
    /// Almost every MASM change to the genesis code changes the exact sizes. An exact-match check
    /// would force each such PR to regenerate the report, so drift accumulates until it exceeds
    /// the tolerance.
    const DRIFT_TOLERANCE_PERCENT: usize = 5;

    /// The part of the checked-in report that the freshness check compares.
    #[derive(Deserialize)]
    struct CheckedInReport {
        genesis_registry: ForestSize,
    }

    /// The checked-in report is within [`DRIFT_TOLERANCE_PERCENT`] of the measured genesis code
    /// registry.
    ///
    /// Only the genesis registry is compared: it is what nodes store, and the per-group breakdown
    /// only attributes its changes.
    #[test]
    fn checked_in_report_matches_genesis_code_registry() -> anyhow::Result<()> {
        let checked_in: CheckedInReport =
            serde_json::from_str(include_str!("../code-registry-size.json"))
                .context("failed to parse the checked-in size report")?;
        let checked_in = checked_in.genesis_registry;
        let measured = code_registry_size()?.genesis_registry;

        let stale: Vec<String> = [
            ("procedures", measured.procedures, checked_in.procedures),
            ("nodes", measured.nodes as usize, checked_in.nodes as usize),
            ("serialized_bytes", measured.serialized_bytes, checked_in.serialized_bytes),
            ("hashless_bytes", measured.hashless_bytes, checked_in.hashless_bytes),
        ]
        .into_iter()
        .filter(|&(_, measured, checked_in)| {
            measured * 100 > checked_in * (100 + DRIFT_TOLERANCE_PERCENT)
                || measured * 100 < checked_in * (100 - DRIFT_TOLERANCE_PERCENT)
        })
        .map(|(field, measured, checked_in)| {
            format!("{field}: measured {measured} vs checked-in {checked_in}")
        })
        .collect();

        assert!(
            stale.is_empty(),
            "code-registry-size.json is stale, more than {DRIFT_TOLERANCE_PERCENT}% from the \
             genesis code registry: {}. Run `make update-generated` and commit the regenerated \
             report",
            stale.join("; "),
        );

        Ok(())
    }

    /// The measured genesis code includes every procedure of the [`MockChain`] genesis code
    /// registry, so code the testing harness registers is not missing from the report.
    #[test]
    fn genesis_code_includes_mock_chain_registry() -> anyhow::Result<()> {
        let groups = genesis_code();
        let measured: BTreeSet<_> = merge(groups.iter().flat_map(|(_, forests)| forests))?
            .local_procedure_digests()
            .collect();

        let missing: Vec<_> = MockChain::new()
            .code_registry()
            .mast()
            .local_procedure_digests()
            .filter(|root| !measured.contains(root))
            .collect();

        assert!(missing.is_empty(), "genesis code misses MockChain procedures: {missing:?}");

        Ok(())
    }
}
