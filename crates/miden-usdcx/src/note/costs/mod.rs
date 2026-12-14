//! Benchmarked consumption costs of the xUSDC notes.
//!
//! Each constant is the number of VM cycles of the xUSDC faucet consuming the note - measured by
//! the `bench-transaction` binary. See [`miden_standards::note::costs`] for the full definition of
//! the canonical transaction, the cycle denomination, and why the values are estimates rather than
//! guaranteed worst cases.
//!
//! The xUSDC MINT and BURN notes run the standard MINT and BURN scripts, but the faucet's mint
//! and burn policies make their consumption more expensive. The costs therefore cannot be resolved
//! by script root and are supplied to the `NetworkNotePricer` in `miden-tx` as overrides through
//! [`UsdcxNote::note_costs`](crate::note::UsdcxNote::note_costs).
//!
//! The table is regenerated with `make update-generated`; a snapshot test in
//! `bench-transaction` fails CI when a checked-in value drifts more than 5% from the measured
//! one (small drift from unrelated changes is tolerated - the pricing safety margin dwarfs
//! it).

use alloc::vec::Vec;

use miden_protocol::note::NoteScriptRoot;
use miden_standards::note::P2idNote;
use miden_standards::note::costs::NoteConsumptionCost;

use super::xreserve_admin::XReserveSetAttesterNote;
use super::xreserve_burn::XReserveBurnNote;
use super::xreserve_mint::XUsdcMintNote;

mod table;
pub use table::*;

// NOTE CONSUMPTION COSTS
// ================================================================================================

impl NoteConsumptionCost for XUsdcMintNote {
    fn consumption_cycles() -> u32 {
        XUSDC_MINT_CONSUMPTION_CYCLES
    }

    fn created_notes() -> Vec<NoteScriptRoot> {
        vec![P2idNote::script_root()]
    }
}

impl NoteConsumptionCost for XReserveBurnNote {
    fn consumption_cycles() -> u32 {
        XUSDC_BURN_CONSUMPTION_CYCLES
    }
}

impl NoteConsumptionCost for XReserveSetAttesterNote {
    fn consumption_cycles() -> u32 {
        XRESERVE_SET_ATTESTER_CONSUMPTION_CYCLES
    }
}
