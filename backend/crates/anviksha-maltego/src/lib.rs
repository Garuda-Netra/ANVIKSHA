//! Optional Maltego graph export and transform bridge (planned).

use anviksha_core::{CrateDescriptor, CrateStage};

/// Returns the canonical descriptor for `anviksha-maltego`.
pub fn crate_descriptor() -> CrateDescriptor {
    let _ = anviksha_intel::crate_descriptor();
    CrateDescriptor {
        name: "anviksha-maltego",
        purpose: "Optional GraphML/MTGX export and local transform adapter",
        stage: CrateStage::Scaffolded,
    }
}
