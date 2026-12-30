#![cfg_attr(not(feature = "concurrent"), no_std)]

#[cfg(feature = "concurrent")]
pub mod batch_benchmarks;
#[cfg(feature = "concurrent")]
pub mod code_registry_size;
#[cfg(feature = "concurrent")]
pub mod context_setups;
#[cfg(feature = "concurrent")]
pub mod cycle_counting_benchmarks;
#[cfg(feature = "concurrent")]
pub mod note_costs;
#[cfg(feature = "concurrent")]
pub mod note_labels;
