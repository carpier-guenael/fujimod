//! Regenerate the XT1 control-ids document from the mapped flat image and
//! assert it reproduces the committed fixture byte-for-byte, plus an always-on
//! check that the committed fixture validates its schema and round-trips its
//! closed type.
//!
//! The image-backed test skips when `FUJIMOD_XT1_FLAT` is unset, since the
//! de-XORed image is gitignored and absent from CI.
//!
//! The fixture's input targets include the body-join claims (row-9
//! focus_assist_button, rows 34-50 shutter_speed_dial, rows 51-69
//! exposure_compensation_dial); regenerating reproduces them exactly.

use fujimod_catalog_controls::FirmwareControlIds;
use fujimod_corpus::{
    Architecture, Index, Region, UnitInput, UnitLayout,
    locators::{claim_targets, control_ids, to_ordered_string},
};
use serde_json::Value;
use std::path::PathBuf;

const FIRMWARE: &str = "xt1-552";
const IMAGE_BASE: u64 = 0x40000;

fn repo_root() -> PathBuf {
    // crates/corpus -> repo root.
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root")
}

fn fixture_path() -> PathBuf {
    repo_root().join("catalog/firmware/xt1/5.52/control-ids.generated.json")
}

fn load(path: &PathBuf) -> Value {
    let bytes = std::fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    serde_json::from_slice(&bytes).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

#[test]
fn regenerated_document_matches_the_committed_fixture() {
    let Ok(image_path) = std::env::var("FUJIMOD_XT1_FLAT") else {
        eprintln!("SKIP: FUJIMOD_XT1_FLAT is unset; the de-XORed image is not available");
        return;
    };

    let bytes = std::fs::read(&image_path).unwrap_or_else(|error| panic!("{image_path}: {error}"));
    let end = IMAGE_BASE + bytes.len() as u64;
    let mut index = Index::new();
    index
        .add_unit(
            UnitInput {
                layout: UnitLayout {
                    firmware: FIRMWARE.into(),
                    unit: "main".into(),
                    architecture: Architecture::Arm32,
                    address_ranges: vec![(IMAGE_BASE, end)],
                    address_aliases: vec![],
                },
                functions: vec![],
            },
            vec![Region {
                address: IMAGE_BASE,
                bytes,
            }],
        )
        .expect("mapped unit");

    let mut generated = control_ids(&index, FIRMWARE).expect("located control ids");
    let controls = load(&repo_root().join("catalog/bodies/xt1/controls.json"));
    let body = load(&repo_root().join("catalog/bodies/xt1/body.json"));
    claim_targets(&mut generated, &controls, &body).expect("body join");

    // The example driver emits `to_ordered_string(..)` followed by a newline;
    // the committed file is stored that way.
    let rendered = format!(
        "{}\n",
        to_ordered_string(&generated).expect("render canonical order")
    );
    let committed = std::fs::read_to_string(fixture_path())
        .unwrap_or_else(|error| panic!("{}: {error}", fixture_path().display()));

    assert_eq!(
        rendered, committed,
        "regenerated control-ids document is not byte-for-byte identical to the committed fixture; \
         re-run `cargo run -p fujimod-corpus --example capture_control_ids` to refresh it"
    );
}

#[test]
fn committed_fixture_validates_its_schema_and_round_trips_its_type() {
    let fixture = load(&fixture_path());
    let schema = load(&repo_root().join("catalog/schemas/control-ids.schema.json"));

    let validator = jsonschema::validator_for(&schema).expect("compile control-ids schema");
    assert!(
        validator.is_valid(&fixture),
        "committed control-ids fixture does not satisfy its schema"
    );

    let decoded = FirmwareControlIds::decode_document(&fixture, "committed fixture")
        .expect("decode committed fixture into its closed type");
    let reserialized = serde_json::to_value(&decoded).expect("serialize decoded fixture");
    let redecoded = FirmwareControlIds::decode_document(&reserialized, "round-trip")
        .expect("decode re-serialized fixture");
    assert_eq!(decoded, redecoded, "fixture does not round-trip its type");
}
