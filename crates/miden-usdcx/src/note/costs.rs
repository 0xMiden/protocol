//! Benchmarked consumption costs for notes whose execution on the xUSDC faucet differs from the
//! corresponding standard note.

use alloc::vec::Vec;

use miden_protocol::note::NoteScriptRoot;
use miden_standards::note::P2idNote;
use miden_standards::note::costs::{NoteConsumptionCost, NoteCost};

use super::xreserve_admin::XReserveSetAttesterNote;
use super::xreserve_burn::XReserveBurnNote;
use super::xreserve_mint::XUsdcMintNote;

/// Cycles of consuming an xUSDC MINT note: empty hook data 48185, maximum hook data 66663.
pub const XUSDC_MINT_CONSUMPTION_CYCLES: u32 = 66663;

/// Cycles of consuming an xUSDC BURN note.
pub const XUSDC_BURN_CONSUMPTION_CYCLES: u32 = 37227;

/// Cycles of consuming an xUSDC set-attester note: enable 33354, disable 33201.
pub const XRESERVE_SET_ATTESTER_CONSUMPTION_CYCLES: u32 = 33354;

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

/// Returns the xUSDC-specific costs keyed by script root, to be supplied as overrides when pricing
/// the xUSDC faucet's fee policy.
pub fn note_costs() -> [(NoteScriptRoot, NoteCost); 3] {
    [
        (XUsdcMintNote::script_root(), NoteCost::of::<XUsdcMintNote>()),
        (XReserveBurnNote::script_root(), NoteCost::of::<XReserveBurnNote>()),
        (
            XReserveSetAttesterNote::script_root(),
            NoteCost::of::<XReserveSetAttesterNote>(),
        ),
    ]
}
