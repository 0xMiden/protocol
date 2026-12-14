use miden_protocol::note::NoteScriptRoot;
use miden_standards::note::costs::NoteCost;

use super::xreserve_admin::XReserveSetAttesterNote;
use super::xreserve_burn::XReserveBurnNote;
use super::xreserve_mint::XUsdcMintNote;

// USDCX NOTE
// ================================================================================================

/// The enum holding the notes priced by `miden-usdcx`, mirroring
/// [`StandardNote`](miden_standards::note::StandardNote).
///
/// [`Self::XUSDC_MINT`] and [`Self::XUSDC_BURN`] share their script roots with the standard MINT
/// and BURN notes, so a script root does not identify a variant.
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsdcxNote {
    XUSDC_MINT,
    XUSDC_BURN,
    XRESERVE_SET_ATTESTER,
}

impl UsdcxNote {
    /// All variants.
    pub const ALL: [Self; 3] = [Self::XUSDC_MINT, Self::XUSDC_BURN, Self::XRESERVE_SET_ATTESTER];

    // PUBLIC ACCESSORS
    // --------------------------------------------------------------------------------------------

    /// Returns the name of this [`UsdcxNote`] variant as a string.
    pub fn name(&self) -> &'static str {
        match self {
            Self::XUSDC_MINT => "XUSDC_MINT",
            Self::XUSDC_BURN => "XUSDC_BURN",
            Self::XRESERVE_SET_ATTESTER => "XRESERVE_SET_ATTESTER",
        }
    }

    /// Returns the script root of the current [`UsdcxNote`] instance.
    pub fn script_root(&self) -> NoteScriptRoot {
        match self {
            Self::XUSDC_MINT => XUsdcMintNote::script_root(),
            Self::XUSDC_BURN => XReserveBurnNote::script_root(),
            Self::XRESERVE_SET_ATTESTER => XReserveSetAttesterNote::script_root(),
        }
    }

    /// Returns the benchmarked consumption cost of this note on the xUSDC faucet.
    pub fn note_cost(&self) -> NoteCost {
        match self {
            Self::XUSDC_MINT => NoteCost::of::<XUsdcMintNote>(),
            Self::XUSDC_BURN => NoteCost::of::<XReserveBurnNote>(),
            Self::XRESERVE_SET_ATTESTER => NoteCost::of::<XReserveSetAttesterNote>(),
        }
    }

    /// Returns the costs of all variants keyed by script root.
    ///
    /// Supply them as overrides when pricing the xUSDC faucet's fee policy with the
    /// `NetworkNotePricer` in `miden-tx`, so they take precedence over the standard MINT and BURN
    /// costs.
    pub fn note_costs() -> [(NoteScriptRoot, NoteCost); 3] {
        Self::ALL.map(|note| (note.script_root(), note.note_cost()))
    }
}
