//! Size report of the genesis code registry.

use std::fs::write;
use std::path::Path;

use anyhow::Context;
use miden_protocol::transaction::TransactionKernel;
use miden_protocol::utils::serde::Serializable;
use miden_protocol::{CoreLibrary, MastForest, ProtocolLib};
use miden_standards::StandardsLib;
use miden_testing::MockChain;
use serde::Serialize;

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
#[derive(Debug, Serialize)]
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
        let mut procedures: Vec<_> = forest.local_procedure_digests().collect();
        procedures.sort();
        procedures.dedup();

        Self {
            procedures: procedures.len(),
            nodes: forest.num_nodes(),
            serialized_bytes: forest.to_bytes().len(),
            hashless_bytes: forest.hashless_size_hint(),
        }
    }
}

/// Measures the genesis code registry of [`MockChain`] and writes the report to `path`.
///
/// The libraries are measured individually as well, so a change to the report can be attributed
/// to the library that caused it.
pub fn write_code_registry_size(path: &Path) -> anyhow::Result<()> {
    let chain = MockChain::new();

    let libraries = [
        ("transaction kernel", TransactionKernel::package()),
        ("core", CoreLibrary::default().package()),
        ("protocol", ProtocolLib::default().package()),
        ("standards", StandardsLib::default().package()),
    ];

    let report = CodeRegistrySize {
        genesis_registry: ForestSize::new(chain.code_registry().mast()),
        libraries: libraries
            .iter()
            .map(|(name, package)| LibrarySize {
                name,
                size: ForestSize::new(package.mast_forest()),
            })
            .collect(),
    };

    let mut serialized =
        serde_json::to_string_pretty(&report).context("failed to serialize the size report")?;
    serialized.push('\n');
    write(path, serialized).context("failed to write the size report")?;

    Ok(())
}
