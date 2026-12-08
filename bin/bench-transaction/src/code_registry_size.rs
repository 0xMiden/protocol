//! Size report of the genesis code registry.

use std::collections::BTreeSet;
use std::fs::write;
use std::path::Path;
use std::sync::Arc;

use anyhow::Context;
use miden_protocol::transaction::TransactionKernel;
use miden_protocol::utils::serde::Serializable;
use miden_protocol::vm::Package;
use miden_protocol::{CoreLibrary, MastForest, ProtocolLib};
use miden_standards::StandardsLib;
use miden_testing::MockChain;
use serde::{Deserialize, Serialize};

// CODE REGISTRY SIZE
// ================================================================================================

/// The size of the genesis code registry and of the libraries it is merged from.
#[derive(Debug, Serialize)]
struct CodeRegistrySize {
    genesis_registry: ForestSize,
    libraries: Vec<LibrarySize>,
}

/// The size of a library that the genesis code registry is merged from.
#[derive(Debug, Serialize)]
struct LibrarySize {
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

/// Measures the genesis code registry of [`MockChain`] and writes the report to `path`.
///
/// The libraries are measured individually as well, so a change to the report can be attributed
/// to the library that caused it.
pub fn write_code_registry_size(path: &Path) -> anyhow::Result<()> {
    let mut serialized = serde_json::to_string_pretty(&code_registry_size())
        .context("failed to serialize the size report")?;
    serialized.push('\n');
    write(path, serialized).context("failed to write the size report")?;

    Ok(())
}

/// Measures the genesis code registry of [`MockChain`] and the libraries it is merged from.
fn code_registry_size() -> CodeRegistrySize {
    CodeRegistrySize {
        genesis_registry: ForestSize::new(MockChain::new().code_registry().mast()),
        libraries: genesis_libraries()
            .iter()
            .map(|(name, package)| LibrarySize {
                name,
                size: ForestSize::new(package.mast_forest()),
            })
            .collect(),
    }
}

/// Returns the libraries that the genesis code registry of [`MockChain`] is merged from, in merge
/// order.
fn genesis_libraries() -> [(&'static str, Arc<Package>); 4] {
    [
        ("transaction kernel", TransactionKernel::package()),
        ("core", CoreLibrary::default().package()),
        ("protocol", ProtocolLib::default().package()),
        ("standards", StandardsLib::default().package()),
    ]
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// Relative drift (in percent) tolerated between the measured genesis code registry and the
    /// checked-in report before the freshness check fails.
    ///
    /// Almost every MASM change to the genesis libraries changes the exact sizes. An exact-match
    /// check would force each such PR to regenerate the report, so drift accumulates until it
    /// exceeds the tolerance.
    const DRIFT_TOLERANCE_PERCENT: usize = 5;

    /// The part of the checked-in report that the freshness check compares.
    #[derive(Deserialize)]
    struct CheckedInReport {
        genesis_registry: ForestSize,
    }

    /// The checked-in report is within [`DRIFT_TOLERANCE_PERCENT`] of the measured genesis code
    /// registry.
    ///
    /// Only the genesis registry is compared: it is what nodes store, and the per-library breakdown
    /// only attributes its changes.
    #[test]
    fn checked_in_report_matches_genesis_code_registry() -> anyhow::Result<()> {
        let checked_in: CheckedInReport =
            serde_json::from_str(include_str!("../code-registry-size.json"))
                .context("failed to parse the checked-in size report")?;
        let checked_in = checked_in.genesis_registry;
        let measured = code_registry_size().genesis_registry;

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

    /// The listed libraries are exactly the ones the genesis code registry is merged from, so the
    /// per-library breakdown cannot drift from the measured registry.
    #[test]
    fn genesis_libraries_match_genesis_code_registry() -> anyhow::Result<()> {
        let libraries = genesis_libraries();
        let (merged, _) =
            MastForest::merge(libraries.iter().map(|(_, package)| package.mast_forest().as_ref()))?;

        assert_eq!(&merged, MockChain::new().code_registry().mast().as_ref());

        Ok(())
    }
}
