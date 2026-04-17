//! Built-in policy packs shipped with Eraser (see repository `assets/packs/`).

use crate::loader::{load_pack_from_str, CompiledPack, RulesError};

macro_rules! include_pack {
    ($file:literal) => {
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../assets/packs/",
            $file
        ))
    };
}

pub fn load_default_builtin_packs() -> Result<Vec<CompiledPack>, RulesError> {
    let sources: &[(&str, &str)] = &[
        ("secrets", include_pack!("secrets.yaml")),
        (
            "malware-indicators",
            include_pack!("malware-indicators.yaml"),
        ),
        ("suspicious-leaks", include_pack!("suspicious-leaks.yaml")),
    ];
    let mut out = Vec::new();
    for (expected_id, yaml) in sources {
        let pack = load_pack_from_str(yaml)?;
        if pack.id.as_str() != *expected_id {
            return Err(RulesError::InvalidPack(format!(
                "pack id mismatch: expected `{expected_id}` got `{}`",
                pack.id
            )));
        }
        out.push(pack);
    }
    Ok(out)
}
