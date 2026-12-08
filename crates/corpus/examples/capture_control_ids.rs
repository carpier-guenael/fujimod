//! Control-ids locator driver. Each stdin line names a firmware and its mapped
//! flat image; stdout carries the located control-input facts as one JSON
//! document. With a physical-controls path the body join assigns control and
//! connection targets; without one every located input stays unclaimed.
//!
//! No `Store` is opened: the locator reads a single mapped unit built here from
//! the de-XORed flat image, so nothing private is needed.
use fujimod_corpus::{
    Architecture, Index, Region, UnitInput, UnitLayout,
    locators::{claim_targets, control_ids, to_ordered_string},
};
use serde::Deserialize;
use serde_json::Value;
use std::io::{self, BufRead};

fn default_base() -> u64 {
    0x40000
}

#[derive(Deserialize)]
struct Input {
    firmware_id: String,
    image_path: String,
    #[serde(default = "default_base")]
    image_base: u64,
    #[serde(default)]
    physical_controls_path: Option<String>,
}

fn load_json(path: &str) -> Result<Value, String> {
    let bytes = std::fs::read(path).map_err(|error| format!("{path}: {error}"))?;
    serde_json::from_slice(&bytes).map_err(|error| format!("{path}: {error}"))
}

fn run(input: &Input) -> Result<Value, String> {
    let bytes = std::fs::read(&input.image_path)
        .map_err(|error| format!("{}: {error}", input.image_path))?;
    let end = input.image_base + bytes.len() as u64;
    let mut index = Index::new();
    index
        .add_unit(
            UnitInput {
                layout: UnitLayout {
                    firmware: input.firmware_id.clone(),
                    unit: "main".into(),
                    architecture: Architecture::Arm32,
                    address_ranges: vec![(input.image_base, end)],
                    address_aliases: vec![],
                },
                functions: vec![],
            },
            vec![Region {
                address: input.image_base,
                bytes,
            }],
        )
        .map_err(|error| error.to_string())?;

    let mut document = control_ids(&index, &input.firmware_id)?;

    if let Some(path) = &input.physical_controls_path {
        let controls = load_json(path)?;
        // The body connections live beside the controls document.
        let body_path = std::path::Path::new(path)
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("body.json");
        let body = load_json(&body_path.to_string_lossy())?;
        claim_targets(&mut document, &controls, &body)?;
    }

    Ok(document)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    for line in io::stdin().lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let input: Input = serde_json::from_str(&line)?;
        match run(&input) {
            // Emit in canonical struct-field order, as the committed files store it.
            Ok(document) => println!("{}", to_ordered_string(&document)?),
            Err(error) => eprintln!("{}: {error}", input.firmware_id),
        }
    }
    Ok(())
}
